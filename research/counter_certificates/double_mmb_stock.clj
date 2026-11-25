;; Wrap the pinned authors' ordinary linked-peaks manager. The only optional
;; shortcut supplies the exact Keccak value of two previously available peaks.
(require '[linked-peaks :as stock] '[state :as st] '[hashing :as h] '[clojure.string :as str])
(import '[java.io BufferedOutputStream DataOutputStream FileOutputStream BufferedWriter FileWriter]
        '[java.nio.file Files Paths] '[java.util HexFormat Arrays])

(let [[source cnt prefix mode query-path] *command-line-args*
      n (Long/parseLong cnt)
      leaves (when-not (= source "scale") (Files/readAllBytes (Paths/get source (make-array String 0))))
      hex (HexFormat/of)
      at (fn [i]
           (let [msg (byte-array 33)]
             (System/arraycopy leaves (* 32 (dec i)) msg 1 32)
             (.formatHex hex (h/keccak256 msg))))
      tags (if leaves (into-array String (map at (range 1 (inc n)))) nil)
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
    (with-redefs [h/leaf-hash (if tags (fn [i] (aget tags (dec i))) stock-leaf)
                  stock/hash-union (if early cached ordinary)]
      (stock/reset-all)
      (with-open [roots (BufferedOutputStream. (FileOutputStream. (str prefix ".roots")))
                  prices (DataOutputStream. (BufferedOutputStream. (FileOutputStream. (str prefix ".work"))))
                  paths (BufferedWriter. (FileWriter. (str prefix ".paths")))]
        (doseq [i (range 1 (inc n))]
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
              (.write paths (str i " " pos " " (:node p) " " (str/join "," cs) "\n")))))))))
