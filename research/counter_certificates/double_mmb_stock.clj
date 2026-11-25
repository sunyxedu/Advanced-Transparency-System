;; Wrap the pinned authors' ordinary linked-peaks manager. The only optional
;; shortcut supplies the exact Keccak value of two previously available peaks.
(require '[linked-peaks :as stock] '[state :as st] '[hashing :as h] '[clojure.string :as str])
(import '[java.io BufferedInputStream FileInputStream BufferedOutputStream DataOutputStream FileOutputStream BufferedWriter FileWriter]
        '[java.util HexFormat])

(let [[source cnt prefix mode query-path encoding] *command-line-args*
      indexed (= encoding "indexed")
      n (Long/parseLong cnt)
      input (when-not (= source "scale") (BufferedInputStream. (FileInputStream. source)))
      hex (HexFormat/of)
      at (fn [i]
           (let [raw (.readNBytes ^BufferedInputStream input 32)
                 offset (if indexed 9 1) msg (byte-array (+ offset 32))]
             (assert (= 32 (alength raw)))
             (when indexed (dotimes [j 8]
                             (aset-byte msg (inc j) (unchecked-byte (bit-and (unsigned-bit-shift-right i (* 8 j)) 255)))))
             (System/arraycopy raw 0 msg offset 32)
             (.formatHex hex (h/keccak256 msg))))
      tags (when input (make-array String n))
      allowed (volatile! 1)
      offer (fn [i] (when tags (when-not (aget tags (dec i)) (aset tags (dec i) (at i))))
                       (vreset! allowed i))
      _ (offer 1)
      queries (group-by first (map #(mapv parse-long (str/split % #" ")) (str/split-lines (slurp query-path))))
      ordinary stock/hash-union
      stock-leaf h/leaf-hash
      pending (volatile! nil)
      consumed (volatile! 0)
      cached (fn [& xs]
               (if (and (= 2 (count xs)) @pending (= (first xs) (nth @pending 0))
                        (= (second xs) (nth @pending 1)))
                 (do (vswap! consumed inc) (nth @pending 2))
                 (apply ordinary xs)))
      early (= mode "early")]
  (h/with-backend :keccak
    (with-redefs [h/leaf-hash (if tags
                                    (fn [i] (assert (<= 1 i @allowed)) (or (aget tags (dec i))
                                                                            (throw (Exception. "future leaf"))))
                                    stock-leaf)
                  stock/hash-union (if early cached ordinary)]
      (stock/reset-all)
      (with-open [roots (BufferedOutputStream. (FileOutputStream. (str prefix ".roots")))
                  prices (DataOutputStream. (BufferedOutputStream. (FileOutputStream. (str prefix ".work"))))
                  paths (BufferedWriter. (FileWriter. (str prefix ".paths")))]
        (doseq [i (range 1 (inc n))]
          (offer i)
          (reset! st/hash-count 0)
          (vreset! consumed 0)
          (let [started (System/nanoTime)
                _ (stock/algo false)
                spent @st/hash-count
                used @consumed
                _ (vreset! pending nil)
                extra (if (and early (even? i) (seq @st/mergeable-stack))
                        (let [right (get @st/node-map (peek @st/mergeable-stack))
                              left (get @st/node-map (:left right))
                              old-range (get @st/range-nodes (:parent right))
                              a (:hash left) b (:hash right)
                              has-word (and (= a (:left old-range)) (= b (:right old-range)))]
                          (assert (and a b))
                          (vreset! pending [a b (if has-word (:hash old-range) (h/node-hash a b))])
                          (if has-word 0 1))
                        0)
                elapsed (- (System/nanoTime) started)]
            (.write roots (.parseHex hex ^String @st/root-belt-node))
            (.writeByte prices spent)
            (.writeByte prices extra)
            (.writeByte prices used)
            (.writeLong prices elapsed))
          (doseq [[_ pos] (get queries i)]
            (let [p (stock/membership-proof-leaf (inc pos) (st/current-atom-states))
                  cs (remove h/phantom? (:co-path p))]
              (.write paths (str i " " pos " " (:node p) " " (str/join "," cs) "\n"))))))))
  (when input (assert (= -1 (.read ^BufferedInputStream input))) (.close ^BufferedInputStream input)))
