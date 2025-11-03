;; Adaptive Fraud Learning System
;; Continuously learns from confirmed fraud cases and false positives to improve
;; detection accuracy, adapt to new fraud techniques, and provide explainable AI outputs.

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u200))
(define-constant err-not-found (err u201))
(define-constant err-already-exists (err u202))
(define-constant err-invalid-input (err u203))
(define-constant err-unauthorized (err u204))
(define-constant err-model-locked (err u205))

;; Learning parameters
(define-constant min-training-samples u100)
(define-constant max-model-versions u50)
(define-constant confidence-threshold u85)
(define-constant adaptation-rate u5)

;; Model performance targets
(define-constant target-accuracy u98)
(define-constant target-false-positive-rate u10)
(define-constant target-detection-rate u98)

;; Data Variables
(define-data-var current-model-version uint u1)
(define-data-var total-fraud-cases uint u0)
(define-data-var total-false-positives uint u0)
(define-data-var total-true-negatives uint u0)
(define-data-var system-accuracy uint u0)
(define-data-var learning-enabled bool true)
(define-data-var last-model-update uint u0)

;; Data Maps

;; Confirmed fraud cases for learning
(define-map fraud-cases
  { case-id: uint }
  {
    tx-id: uint,
    account: principal,
    amount: uint,
    fraud-type: (string-ascii 50),
    pattern-signature: (buff 32),
    confirmed-at: uint,
    severity: uint,
    investigation-notes: (string-ascii 200)
  }
)

;; False positive records for accuracy improvement
(define-map false-positive-cases
  { case-id: uint }
  {
    tx-id: uint,
    account: principal,
    original-risk-score: uint,
    actual-risk-score: uint,
    reported-at: uint,
    correction-applied: bool,
    reason: (string-ascii 150)
  }
)

;; Model versions and their performance metrics
(define-map model-versions
  { version: uint }
  {
    deployed-at: uint,
    accuracy: uint,
    false-positive-rate: uint,
    detection-rate: uint,
    training-samples: uint,
    is-active: bool,
    performance-score: uint
  }
)

;; Fraud pattern library
(define-map fraud-patterns
  { pattern-signature: (buff 32) }
  {
    fraud-type: (string-ascii 50),
    frequency: uint,
    first-detected: uint,
    last-detected: uint,
    risk-weight: uint,
    is-evolving: bool
  }
)

;; Adaptation history tracking
(define-map adaptation-logs
  { log-id: uint }
  {
    timestamp: uint,
    model-version: uint,
    adaptation-type: (string-ascii 50),
    metrics-before: { accuracy: uint, fp-rate: uint, detection-rate: uint },
    metrics-after: { accuracy: uint, fp-rate: uint, detection-rate: uint },
    description: (string-ascii 200)
  }
)

;; Fraud trend analysis
(define-map fraud-trends
  { period: uint }
  {
    total-cases: uint,
    unique-patterns: uint,
    average-severity: uint,
    emerging-patterns: uint,
    trend-direction: (string-ascii 20)
  }
)

;; Explainable AI decision records
(define-map decision-explanations
  { tx-id: uint }
  {
    decision: (string-ascii 20),
    confidence: uint,
    primary-factors: (list 5 (string-ascii 50)),
    risk-breakdown: { amount: uint, velocity: uint, location: uint, device: uint },
    model-version: uint,
    explanation-text: (string-ascii 300)
  }
)

;; Read-only functions

(define-read-only (get-fraud-case (case-id uint))
  (map-get? fraud-cases { case-id: case-id })
)

(define-read-only (get-false-positive-case (case-id uint))
  (map-get? false-positive-cases { case-id: case-id })
)

(define-read-only (get-model-version (version uint))
  (map-get? model-versions { version: version })
)

(define-read-only (get-current-model-info)
  (let
    (
      (current-version (var-get current-model-version))
    )
    (map-get? model-versions { version: current-version })
  )
)

(define-read-only (get-fraud-pattern (pattern-signature (buff 32)))
  (map-get? fraud-patterns { pattern-signature: pattern-signature })
)

(define-read-only (get-decision-explanation (tx-id uint))
  (map-get? decision-explanations { tx-id: tx-id })
)

(define-read-only (get-fraud-trend (period uint))
  (map-get? fraud-trends { period: period })
)

(define-read-only (get-system-performance)
  {
    accuracy: (var-get system-accuracy),
    total-fraud-cases: (var-get total-fraud-cases),
    total-false-positives: (var-get total-false-positives),
    total-true-negatives: (var-get total-true-negatives),
    current-model-version: (var-get current-model-version),
    learning-enabled: (var-get learning-enabled),
    last-update: (var-get last-model-update)
  }
)

(define-read-only (calculate-false-positive-rate)
  (let
    (
      (fp (var-get total-false-positives))
      (total-decisions (+ (+ (var-get total-fraud-cases) fp) (var-get total-true-negatives)))
    )
    (if (> total-decisions u0)
      (/ (* fp u100) total-decisions)
      u0
    )
  )
)

(define-read-only (calculate-detection-rate)
  (let
    (
      (detected (var-get total-fraud-cases))
      (total-fraud (+ detected (var-get total-false-positives)))
    )
    (if (> total-fraud u0)
      (/ (* detected u100) total-fraud)
      u0
    )
  )
)

;; Public functions

;; Record confirmed fraud case for learning
(define-public (record-fraud-case
    (case-id uint)
    (tx-id uint)
    (account principal)
    (amount uint)
    (fraud-type (string-ascii 50))
    (pattern-signature (buff 32))
    (severity uint)
    (investigation-notes (string-ascii 200))
  )
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-none (map-get? fraud-cases { case-id: case-id })) err-already-exists)
    (asserts! (var-get learning-enabled) err-unauthorized)
    
    (map-set fraud-cases
      { case-id: case-id }
      {
        tx-id: tx-id,
        account: account,
        amount: amount,
        fraud-type: fraud-type,
        pattern-signature: pattern-signature,
        confirmed-at: stacks-block-height,
        severity: severity,
        investigation-notes: investigation-notes
      }
    )
    
    ;; Update fraud pattern library
    (update-fraud-pattern pattern-signature fraud-type severity)
    
    ;; Update system metrics
    (var-set total-fraud-cases (+ (var-get total-fraud-cases) u1))
    (update-system-accuracy)
    
    (ok true)
  )
)

;; Record false positive for model improvement
(define-public (record-false-positive
    (case-id uint)
    (tx-id uint)
    (account principal)
    (original-risk-score uint)
    (actual-risk-score uint)
    (reason (string-ascii 150))
  )
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-none (map-get? false-positive-cases { case-id: case-id })) err-already-exists)
    
    (map-set false-positive-cases
      { case-id: case-id }
      {
        tx-id: tx-id,
        account: account,
        original-risk-score: original-risk-score,
        actual-risk-score: actual-risk-score,
        reported-at: stacks-block-height,
        correction-applied: false,
        reason: reason
      }
    )
    
    ;; Update metrics
    (var-set total-false-positives (+ (var-get total-false-positives) u1))
    (update-system-accuracy)
    
    (ok true)
  )
)

;; Deploy new model version
(define-public (deploy-model-version
    (version uint)
    (accuracy uint)
    (false-positive-rate uint)
    (detection-rate uint)
    (training-samples uint)
  )
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-none (map-get? model-versions { version: version })) err-already-exists)
    (asserts! (>= training-samples min-training-samples) err-invalid-input)
    
    ;; Deactivate current model
    (let
      (
        (current-version (var-get current-model-version))
      )
      (match (map-get? model-versions { version: current-version })
        current-model
          (map-set model-versions
            { version: current-version }
            (merge current-model { is-active: false })
          )
        true
      )
    )
    
    ;; Deploy new model
    (let
      (
        (performance-score (calculate-performance-score accuracy false-positive-rate detection-rate))
      )
      (map-set model-versions
        { version: version }
        {
          deployed-at: stacks-block-height,
          accuracy: accuracy,
          false-positive-rate: false-positive-rate,
          detection-rate: detection-rate,
          training-samples: training-samples,
          is-active: true,
          performance-score: performance-score
        }
      )
      
      (var-set current-model-version version)
      (var-set system-accuracy accuracy)
      (var-set last-model-update stacks-block-height)
      
      (ok true)
    )
  )
)

;; Generate fraud trend report
(define-public (generate-trend-report
    (period uint)
    (total-cases uint)
    (unique-patterns uint)
    (average-severity uint)
    (emerging-patterns uint)
    (trend-direction (string-ascii 20))
  )
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (map-set fraud-trends
      { period: period }
      {
        total-cases: total-cases,
        unique-patterns: unique-patterns,
        average-severity: average-severity,
        emerging-patterns: emerging-patterns,
        trend-direction: trend-direction
      }
    )
    
    (ok true)
  )
)

;; Store explainable decision
(define-public (store-decision-explanation
    (tx-id uint)
    (decision (string-ascii 20))
    (confidence uint)
    (primary-factors (list 5 (string-ascii 50)))
    (amount-risk uint)
    (velocity-risk uint)
    (location-risk uint)
    (device-risk uint)
    (explanation-text (string-ascii 300))
  )
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (map-set decision-explanations
      { tx-id: tx-id }
      {
        decision: decision,
        confidence: confidence,
        primary-factors: primary-factors,
        risk-breakdown: { 
          amount: amount-risk, 
          velocity: velocity-risk, 
          location: location-risk, 
          device: device-risk 
        },
        model-version: (var-get current-model-version),
        explanation-text: explanation-text
      }
    )
    
    (ok true)
  )
)

;; Log adaptation event
(define-public (log-adaptation
    (log-id uint)
    (adaptation-type (string-ascii 50))
    (accuracy-before uint)
    (fp-rate-before uint)
    (detection-before uint)
    (accuracy-after uint)
    (fp-rate-after uint)
    (detection-after uint)
    (description (string-ascii 200))
  )
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (map-set adaptation-logs
      { log-id: log-id }
      {
        timestamp: stacks-block-height,
        model-version: (var-get current-model-version),
        adaptation-type: adaptation-type,
        metrics-before: { 
          accuracy: accuracy-before, 
          fp-rate: fp-rate-before, 
          detection-rate: detection-before 
        },
        metrics-after: { 
          accuracy: accuracy-after, 
          fp-rate: fp-rate-after, 
          detection-rate: detection-after 
        },
        description: description
      }
    )
    
    (ok true)
  )
)

;; Toggle learning system
(define-public (toggle-learning (enabled bool))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (var-set learning-enabled enabled)
    (ok true)
  )
)

;; Private helper functions

(define-private (update-fraud-pattern
    (pattern-signature (buff 32))
    (fraud-type (string-ascii 50))
    (severity uint)
  )
  (match (map-get? fraud-patterns { pattern-signature: pattern-signature })
    pattern
      (map-set fraud-patterns
        { pattern-signature: pattern-signature }
        {
          fraud-type: fraud-type,
          frequency: (+ (get frequency pattern) u1),
          first-detected: (get first-detected pattern),
          last-detected: stacks-block-height,
          risk-weight: (calculate-risk-weight (+ (get frequency pattern) u1) severity),
          is-evolving: (is-pattern-evolving pattern)
        }
      )
    (map-set fraud-patterns
      { pattern-signature: pattern-signature }
      {
        fraud-type: fraud-type,
        frequency: u1,
        first-detected: stacks-block-height,
        last-detected: stacks-block-height,
        risk-weight: severity,
        is-evolving: false
      }
    )
  )
)

(define-private (calculate-risk-weight (frequency uint) (severity uint))
  (let
    (
      (freq-factor (/ frequency u10))
      (combined-weight (+ (* severity u2) freq-factor))
    )
    (if (> combined-weight u100)
      u100
      combined-weight
    )
  )
)

(define-private (is-pattern-evolving (pattern (tuple 
    (fraud-type (string-ascii 50))
    (frequency uint)
    (first-detected uint)
    (last-detected uint)
    (risk-weight uint)
    (is-evolving bool)
  )))
  (let
    (
      (time-span (- stacks-block-height (get first-detected pattern)))
      (frequency (get frequency pattern))
    )
    (and (> time-span u100) (> frequency u10))
  )
)

(define-private (update-system-accuracy)
  (let
    (
      (total-cases (var-get total-fraud-cases))
      (false-positives (var-get total-false-positives))
      (true-negatives (var-get total-true-negatives))
      (total-decisions (+ (+ total-cases false-positives) true-negatives))
    )
    (if (> total-decisions u0)
      (let
        (
          (correct-decisions (+ total-cases true-negatives))
          (accuracy (/ (* correct-decisions u100) total-decisions))
        )
        (var-set system-accuracy accuracy)
      )
      true
    )
  )
)

(define-private (calculate-performance-score
    (accuracy uint)
    (false-positive-rate uint)
    (detection-rate uint)
  )
  (let
    (
      (accuracy-score (* accuracy u4))
      (fp-penalty (* false-positive-rate u2))
      (detection-score (* detection-rate u4))
      (total-score (- (+ accuracy-score detection-score) fp-penalty))
    )
    (if (> total-score u100)
      u100
      total-score
    )
  )
)

(define-private (evaluate-adaptation-need)
  (let
    (
      (current-fp-rate (calculate-false-positive-rate))
      (current-detection-rate (calculate-detection-rate))
    )
    (if (or 
          (> current-fp-rate target-false-positive-rate)
          (< current-detection-rate target-detection-rate)
        )
      (ok true) ;; Adaptation recommended
      (ok false) ;; No adaptation needed
    )
  )
)


;; title: adaptive-fraud-learning-system
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

