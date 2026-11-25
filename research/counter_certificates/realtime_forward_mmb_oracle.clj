;; Compute all paper F-MMB roots using the authors' unmodified chronological
;; peak geometry, with SHA-256 as H and 32 zero bytes as the unary default.
(require '[primitives.core :as upstream])
(import '[java.io BufferedInputStream BufferedOutputStream FileInputStream FileOutputStream]
        '[java.security MessageDigest]
        '[java.util ArrayList])

(def sha (MessageDigest/getInstance "SHA-256"))
(defn pair [^bytes a ^bytes b]
  (.update sha a)
  (.digest sha b))

(let [[input output] *command-line-args*
      levels (vec (repeatedly 64 #(ArrayList.)))
      zero (byte-array 32)]
  (with-open [in (BufferedInputStream. (FileInputStream. input))
              out (BufferedOutputStream. (FileOutputStream. output))]
    (loop [n 1]
      (let [leaf (.readNBytes in 32)]
        (when (pos? (alength leaf))
          (assert (= 32 (alength leaf)))
          (loop [h 0 value leaf]
            (let [^ArrayList tier (levels h)]
              (.add tier value)
              (when (even? (.size tier))
                (recur (inc h) (pair (.get tier (- (.size tier) 2)) value)))))
          (let [[size root]
                (reduce (fn [[start prior] h]
                          (let [w (bit-shift-left 1 h)
                                ^ArrayList tier (levels h)]
                            [(+ start w) (pair prior (.get tier (quot start w)))]))
                        [0 zero] (upstream/S-n n))]
            (assert (= size n))
            (.write out ^bytes root))
          (recur (inc n)))))))
