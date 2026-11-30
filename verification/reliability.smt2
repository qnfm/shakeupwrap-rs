; Run with z3. Expected: unsat, unsat, sat, unsat, sat.
(set-logic QF_LIA)

; Window proof, independent of stream length. f = available permits,
; h = acquired but not yet submitted, j = submitted but not yet retired.
; Lost/discarded permits need not be represented (hence <= rather than =).
(declare-const W Int)
(declare-const f Int)
(declare-const h Int)
(declare-const j Int)
(define-fun inv ((f Int) (h Int) (j Int)) Bool
  (and (>= f 0) (>= h 0) (>= j 0) (<= (+ f h j) W)))
(assert (> W 0))
(push)
(assert (not (inv W 0 0)))
(check-sat)
(pop)

; Negate preservation by ANY enabled step. Worker/reorder transfers do
; not change any count. Dropping several jobs is repeated discard.
(assert (inv f h j))
(push)
(assert (or
  (and (> f 0) (not (inv (- f 1) (+ h 1) j))) ; recv permit
  (and (> h 0) (not (inv f (- h 1) (+ j 1)))) ; submit exactly one job
  (and (> j 0) (not (inv (+ f 1) h (- j 1)))) ; ordered write + return
  (and (> h 0) (not (inv f (- h 1) j)))       ; cancel before send
  (and (> j 0) (not (inv f h (- j 1))))       ; retire without return
  (and (> f 0) (not (inv (- f 1) h j)))))     ; close/drop available token
(check-sat)
(pop)
(push)
; Negative control: allow submission without acquiring a permit.
(assert (and (= j W) (not (inv f h (+ j 1)))))
(check-sat)
(pop)

; Successful direct pipe: logical event times, not wall-clock times.
; A full header cannot be received before its bytes have been written.
(declare-const key_ready Int)
(declare-const header_sent Int)
(declare-const header_received Int)
(declare-const open_key Int)
(assert (< key_ready header_sent))
(assert (< header_sent header_received))
(assert (< open_key key_ready)) ; the bad interleaving
(push)
(assert (< header_received open_key)) ; current decrypt
(check-sat)
(pop)
(assert (< open_key header_received)) ; old decrypt
(check-sat)
