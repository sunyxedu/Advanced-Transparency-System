(set-logic QF_BV)
(declare-fun word () (_ BitVec 32))
(declare-fun needle () (_ BitVec 8))
(define-fun x () (_ BitVec 32)
  (bvxor word (bvmul ((_ zero_extend 24) needle) #x01010101)))
(define-fun detected () Bool
  (distinct #x00000000
    (bvand (bvxor (bvand x #x80808080) #x80808080) (bvadd x #xfefefeff))))
(define-fun present () Bool
  (or (= ((_ extract 7 0) word) needle)
      (= ((_ extract 15 8) word) needle)
      (= ((_ extract 23 16) word) needle)
      (= ((_ extract 31 24) word) needle)))
(assert (distinct detected present))
(check-sat)
