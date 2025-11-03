;; Transaction Pattern Analyzer
;; A comprehensive fraud detection system that monitors transaction patterns,
;; analyzes user behavior, detects anomalies, and assigns risk scores in real-time.

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-invalid-amount (err u103))
(define-constant err-invalid-score (err u104))
(define-constant err-unauthorized (err u105))
(define-constant err-account-suspended (err u106))

;; Risk score thresholds
(define-constant low-risk-threshold u25)
(define-constant medium-risk-threshold u50)
(define-constant high-risk-threshold u75)
(define-constant critical-risk-threshold u90)

;; Transaction limits
(define-constant max-transaction-amount u1000000)
(define-constant suspicious-velocity-count u10)
(define-constant time-window-blocks u144) ;; Approximately 24 hours

;; Data Variables
(define-data-var total-transactions-analyzed uint u0)
(define-data-var total-flagged-transactions uint u0)
(define-data-var total-accounts-monitored uint u0)
(define-data-var system-active bool true)

;; Data Maps

;; Account transaction history and behavior profiles
(define-map account-profiles
  { account: principal }
  {
    total-transactions: uint,
    total-amount: uint,
    average-amount: uint,
    last-transaction-block: uint,
    risk-score: uint,
    flagged-count: uint,
    is-suspended: bool,
    registered-block: uint
  }
)

;; Individual transaction records with risk assessment
(define-map transaction-records
  { tx-id: uint }
  {
    sender: principal,
    recipient: principal,
    amount: uint,
    timestamp: uint,
    risk-score: uint,
    is-flagged: bool,
    location-hash: (buff 32),
    device-fingerprint: (buff 32)
  }
)

;; Device tracking for fingerprint analysis
(define-map device-registry
  { device-fingerprint: (buff 32) }
  {
    associated-accounts: (list 10 principal),
    first-seen: uint,
    last-seen: uint,
    transaction-count: uint,
    risk-level: uint
  }
)

;; Location-based pattern tracking
(define-map location-patterns
  { account: principal, location-hash: (buff 32) }
  {
    transaction-count: uint,
    total-amount: uint,
    first-seen: uint,
    last-seen: uint,
    is-suspicious: bool
  }
)

;; Network connection mapping for fraud ring detection
(define-map account-connections
  { account-a: principal, account-b: principal }
  {
    connection-strength: uint,
    shared-transactions: uint,
    first-interaction: uint,
    risk-correlation: uint
  }
)

;; Real-time velocity tracking
(define-map velocity-tracking
  { account: principal, time-window: uint }
  {
    transaction-count: uint,
    total-amount: uint,
    unique-recipients: uint
  }
)

;; Read-only functions

(define-read-only (get-account-profile (account principal))
  (map-get? account-profiles { account: account })
)

(define-read-only (get-transaction-record (tx-id uint))
  (map-get? transaction-records { tx-id: tx-id })
)

(define-read-only (get-device-info (device-fp (buff 32)))
  (map-get? device-registry { device-fingerprint: device-fp })
)

(define-read-only (get-location-pattern (account principal) (location (buff 32)))
  (map-get? location-patterns { account: account, location-hash: location })
)

(define-read-only (get-connection-strength (account-a principal) (account-b principal))
  (map-get? account-connections { account-a: account-a, account-b: account-b })
)

(define-read-only (get-system-stats)
  {
    total-transactions: (var-get total-transactions-analyzed),
    total-flagged: (var-get total-flagged-transactions),
    total-accounts: (var-get total-accounts-monitored),
    system-active: (var-get system-active)
  }
)

(define-read-only (calculate-risk-level (risk-score uint))
  (if (<= risk-score low-risk-threshold)
    "low"
    (if (<= risk-score medium-risk-threshold)
      "medium"
      (if (<= risk-score high-risk-threshold)
        "high"
        "critical"
      )
    )
  )
)

(define-read-only (is-account-suspended (account principal))
  (match (map-get? account-profiles { account: account })
    profile (get is-suspended profile)
    false
  )
)

;; Public functions

;; Register new account for monitoring
(define-public (register-account (account principal))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-none (map-get? account-profiles { account: account })) err-already-exists)
    
    (map-set account-profiles
      { account: account }
      {
        total-transactions: u0,
        total-amount: u0,
        average-amount: u0,
        last-transaction-block: u0,
        risk-score: u0,
        flagged-count: u0,
        is-suspended: false,
        registered-block: stacks-block-height
      }
    )
    
    (var-set total-accounts-monitored (+ (var-get total-accounts-monitored) u1))
    (ok true)
  )
)

;; Analyze transaction and calculate risk score
(define-public (analyze-transaction 
    (tx-id uint)
    (sender principal)
    (recipient principal)
    (amount uint)
    (location-hash (buff 32))
    (device-fingerprint (buff 32))
  )
  (let
    (
      (sender-profile (unwrap! (map-get? account-profiles { account: sender }) err-not-found))
      (current-block stacks-block-height)
      (base-risk-score u0)
    )
    
    ;; Check if account is suspended
    (asserts! (not (get is-suspended sender-profile)) err-account-suspended)
    (asserts! (var-get system-active) err-unauthorized)
    (asserts! (<= amount max-transaction-amount) err-invalid-amount)
    
    ;; Calculate risk score based on multiple factors
    (let
      (
        (amount-risk (calculate-amount-risk amount (get average-amount sender-profile)))
        (velocity-risk (calculate-velocity-risk sender current-block))
        (location-risk (calculate-location-risk sender location-hash))
        (device-risk (calculate-device-risk device-fingerprint))
        (total-risk (+ (+ amount-risk velocity-risk) (+ location-risk device-risk)))
        (is-flagged (>= total-risk high-risk-threshold))
      )
      
      ;; Store transaction record
      (map-set transaction-records
        { tx-id: tx-id }
        {
          sender: sender,
          recipient: recipient,
          amount: amount,
          timestamp: current-block,
          risk-score: total-risk,
          is-flagged: is-flagged,
          location-hash: location-hash,
          device-fingerprint: device-fingerprint
        }
      )
      
      ;; Update account profile
      (map-set account-profiles
        { account: sender }
        {
          total-transactions: (+ (get total-transactions sender-profile) u1),
          total-amount: (+ (get total-amount sender-profile) amount),
          average-amount: (/ (+ (get total-amount sender-profile) amount) 
                            (+ (get total-transactions sender-profile) u1)),
          last-transaction-block: current-block,
          risk-score: total-risk,
          flagged-count: (if is-flagged 
                           (+ (get flagged-count sender-profile) u1)
                           (get flagged-count sender-profile)),
          is-suspended: (get is-suspended sender-profile),
          registered-block: (get registered-block sender-profile)
        }
      )
      
      ;; Update device tracking
      (update-device-registry device-fingerprint sender current-block)
      
      ;; Update location patterns
      (update-location-pattern sender location-hash amount current-block)
      
      ;; Track account connections
      (update-account-connection sender recipient current-block)
      
      ;; Update system statistics
      (var-set total-transactions-analyzed (+ (var-get total-transactions-analyzed) u1))
      (if is-flagged
        (var-set total-flagged-transactions (+ (var-get total-flagged-transactions) u1))
        true
      )
      
      (ok { tx-id: tx-id, risk-score: total-risk, is-flagged: is-flagged })
    )
  )
)

;; Suspend account due to high fraud risk
(define-public (suspend-account (account principal))
  (let
    (
      (profile (unwrap! (map-get? account-profiles { account: account }) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (map-set account-profiles
      { account: account }
      (merge profile { is-suspended: true })
    )
    
    (ok true)
  )
)

;; Reactivate suspended account
(define-public (reactivate-account (account principal))
  (let
    (
      (profile (unwrap! (map-get? account-profiles { account: account }) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (map-set account-profiles
      { account: account }
      (merge profile { is-suspended: false, risk-score: u0, flagged-count: u0 })
    )
    
    (ok true)
  )
)

;; Toggle system active state
(define-public (toggle-system (active bool))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (var-set system-active active)
    (ok true)
  )
)

;; Private helper functions

(define-private (calculate-amount-risk (amount uint) (average-amount uint))
  (if (is-eq average-amount u0)
    u10
    (let
      (
        (deviation (if (> amount average-amount)
                     (/ (* (- amount average-amount) u100) average-amount)
                     u0))
      )
      (if (> deviation u200) u30
        (if (> deviation u100) u20
          (if (> deviation u50) u10
            u5
          )
        )
      )
    )
  )
)

(define-private (calculate-velocity-risk (account principal) (current-block uint))
  (let
    (
      (time-window (/ current-block time-window-blocks))
      (velocity (default-to 
                  { transaction-count: u0, total-amount: u0, unique-recipients: u0 }
                  (map-get? velocity-tracking { account: account, time-window: time-window })))
    )
    (if (>= (get transaction-count velocity) suspicious-velocity-count)
      u25
      (if (>= (get transaction-count velocity) (/ suspicious-velocity-count u2))
        u15
        u5
      )
    )
  )
)

(define-private (calculate-location-risk (account principal) (location-hash (buff 32)))
  (match (map-get? location-patterns { account: account, location-hash: location-hash })
    pattern (if (get is-suspicious pattern) u20 u5)
    u15
  )
)

(define-private (calculate-device-risk (device-fingerprint (buff 32)))
  (match (map-get? device-registry { device-fingerprint: device-fingerprint })
    device (if (>= (get risk-level device) u50) u25 u5)
    u10
  )
)

(define-private (update-device-registry (device-fp (buff 32)) (account principal) (current-block uint))
  (match (map-get? device-registry { device-fingerprint: device-fp })
    device
      (map-set device-registry
        { device-fingerprint: device-fp }
        {
          associated-accounts: (get associated-accounts device),
          first-seen: (get first-seen device),
          last-seen: current-block,
          transaction-count: (+ (get transaction-count device) u1),
          risk-level: (get risk-level device)
        }
      )
    (map-set device-registry
      { device-fingerprint: device-fp }
      {
        associated-accounts: (list account),
        first-seen: current-block,
        last-seen: current-block,
        transaction-count: u1,
        risk-level: u0
      }
    )
  )
)

(define-private (update-location-pattern 
    (account principal) 
    (location-hash (buff 32)) 
    (amount uint) 
    (current-block uint)
  )
  (match (map-get? location-patterns { account: account, location-hash: location-hash })
    pattern
      (map-set location-patterns
        { account: account, location-hash: location-hash }
        {
          transaction-count: (+ (get transaction-count pattern) u1),
          total-amount: (+ (get total-amount pattern) amount),
          first-seen: (get first-seen pattern),
          last-seen: current-block,
          is-suspicious: (get is-suspicious pattern)
        }
      )
    (map-set location-patterns
      { account: account, location-hash: location-hash }
      {
        transaction-count: u1,
        total-amount: amount,
        first-seen: current-block,
        last-seen: current-block,
        is-suspicious: false
      }
    )
  )
)

(define-private (update-account-connection 
    (account-a principal) 
    (account-b principal) 
    (current-block uint)
  )
  (match (map-get? account-connections { account-a: account-a, account-b: account-b })
    connection
      (map-set account-connections
        { account-a: account-a, account-b: account-b }
        {
          connection-strength: (+ (get connection-strength connection) u1),
          shared-transactions: (+ (get shared-transactions connection) u1),
          first-interaction: (get first-interaction connection),
          risk-correlation: (get risk-correlation connection)
        }
      )
    (map-set account-connections
      { account-a: account-a, account-b: account-b }
      {
        connection-strength: u1,
        shared-transactions: u1,
        first-interaction: current-block,
        risk-correlation: u0
      }
    )
  )
)


;; title: transaction-pattern-analyzer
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

