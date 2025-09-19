;; mystical-compendium-oversight-protocol
;; Implements comprehensive validation protocols and access control mechanisms

;; Error response definitions for operational status reporting
(define-constant ERR-ARTIFACT-NOT-FOUND (err u401))
(define-constant ERR-INVALID-RECIPIENT (err u402)) 
(define-constant ERR-UNAUTHORIZED-ACCESS (err u403))
(define-constant ERR-VIEW-PERMISSION-DENIED (err u404))
(define-constant ERR-ARTIFACT-EXISTS (err u405))
(define-constant ERR-INVALID-VALUE-RANGE (err u406))
(define-constant ERR-INSUFFICIENT-PRIVILEGES (err u407)) 
(define-constant ERR-MALFORMED-IDENTIFIER (err u408))

;; Protocol deployment administrator principal
(define-constant VAULT-ADMINISTRATOR tx-sender)

;; Artifact access control mapping structure
(define-map steward-permissions
  { artifact-id: uint, viewer: principal }
  { access-authorized: bool }
)

;; Sequential artifact identification counter
(define-data-var next-artifact-sequence uint u0)

;; Primary artifact metadata storage repository
(define-map artifact-vault-storage
  { artifact-id: uint }
  {
    identifier-name: (string-ascii 64),
    guardian-principal: principal,
    power-level: uint,
    creation-height: uint,
    metadata-description: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Validation helper for category tag formatting
(define-private (validate-category-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Category tags collection validation processor
(define-private (validate-all-categories (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-category-tag tags)) (len tags))
  )
)

;; Artifact existence verification utility
(define-private (artifact-record-exists (artifact-id uint))
  (is-some (map-get? artifact-vault-storage { artifact-id: artifact-id }))
)

;; String boundary validation function
(define-private (check-string-limits (text (string-ascii 64)) (min-chars uint) (max-chars uint))
  (and 
    (>= (len text) min-chars)
    (<= (len text) max-chars)
  )
)

;; Guardian authorization verification
(define-private (verify-guardian-status (artifact-id uint) (candidate principal))
  (match (map-get? artifact-vault-storage { artifact-id: artifact-id })
    record (is-eq (get guardian-principal record) candidate)
    false
  )
)

;; Power level extraction utility
(define-private (get-artifact-power (artifact-id uint))
  (default-to u0 
    (get power-level 
      (map-get? artifact-vault-storage { artifact-id: artifact-id })
    )
  )
)

;; Counter increment operation
(define-private (increment-sequence-counter)
  (let ((current-seq (var-get next-artifact-sequence)))
    (var-set next-artifact-sequence (+ current-seq u1))
    (ok current-seq)
  )
)

;; Primary artifact registration interface
(define-public (register-new-artifact (name (string-ascii 64)) (power uint) (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (sequence-id (+ (var-get next-artifact-sequence) u1))
    )
    ;; Comprehensive input validation suite
    (asserts! (and (> (len name) u0) (< (len name) u65)) ERR-MALFORMED-IDENTIFIER)
    (asserts! (and (> power u0) (< power u1000000000)) ERR-INVALID-VALUE-RANGE)
    (asserts! (and (> (len description) u0) (< (len description) u129)) ERR-MALFORMED-IDENTIFIER)
    (asserts! (validate-all-categories tags) ERR-MALFORMED-IDENTIFIER)

    ;; Store artifact record in vault
    (map-insert artifact-vault-storage
      { artifact-id: sequence-id }
      {
        identifier-name: name,
        guardian-principal: tx-sender,
        power-level: power,
        creation-height: block-height,
        metadata-description: description,
        category-tags: tags
      }
    )

    ;; Grant initial access to creator
    (map-insert steward-permissions
      { artifact-id: sequence-id, viewer: tx-sender }
      { access-authorized: true }
    )

    ;; Update sequence counter
    (var-set next-artifact-sequence sequence-id)
    (ok sequence-id)
  )
)

;; Guardian transfer operation
(define-public (transfer-guardianship (artifact-id uint) (new-guardian principal))
  (let
    (
      (artifact-record (unwrap! (map-get? artifact-vault-storage { artifact-id: artifact-id }) ERR-ARTIFACT-NOT-FOUND))
    )
    (asserts! (artifact-record-exists artifact-id) ERR-ARTIFACT-NOT-FOUND)
    (asserts! (is-eq (get guardian-principal artifact-record) tx-sender) ERR-INSUFFICIENT-PRIVILEGES)

    ;; Execute guardianship transfer
    (map-set artifact-vault-storage
      { artifact-id: artifact-id }
      (merge artifact-record { guardian-principal: new-guardian })
    )
    (ok true)
  )
)

;; Artifact metadata retrieval function
(define-public (get-artifact-description (artifact-id uint))
  (let
    (
      (record-data (unwrap! (map-get? artifact-vault-storage { artifact-id: artifact-id }) ERR-ARTIFACT-NOT-FOUND))
    )
    (ok (get metadata-description record-data))
  )
)

;; Access permission verification
(define-public (check-viewer-access (artifact-id uint) (viewer principal))
  (let
    (
      (permission-record (map-get? steward-permissions { artifact-id: artifact-id, viewer: viewer }))
    )
    (ok (is-some permission-record))
  )
)

;; Category count computation
(define-public (count-artifact-categories (artifact-id uint))
  (let
    (
      (record-data (unwrap! (map-get? artifact-vault-storage { artifact-id: artifact-id }) ERR-ARTIFACT-NOT-FOUND))
    )
    (ok (len (get category-tags record-data)))
  )
)

;; Name format validation interface
(define-public (check-name-validity (name (string-ascii 64)))
  (ok (and (> (len name) u0) (<= (len name) u64)))
)

;; Comprehensive artifact update operation
(define-public (update-artifact-metadata (artifact-id uint) (new-name (string-ascii 64)) (new-power uint) (new-description (string-ascii 128)) (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (current-record (unwrap! (map-get? artifact-vault-storage { artifact-id: artifact-id }) ERR-ARTIFACT-NOT-FOUND))
    )
    ;; Authorization and validation checks
    (asserts! (artifact-record-exists artifact-id) ERR-ARTIFACT-NOT-FOUND)
    (asserts! (is-eq (get guardian-principal current-record) tx-sender) ERR-INSUFFICIENT-PRIVILEGES)
    (asserts! (and (> (len new-name) u0) (< (len new-name) u65)) ERR-MALFORMED-IDENTIFIER)
    (asserts! (and (> new-power u0) (< new-power u1000000000)) ERR-INVALID-VALUE-RANGE)
    (asserts! (and (> (len new-description) u0) (< (len new-description) u129)) ERR-MALFORMED-IDENTIFIER)
    (asserts! (validate-all-categories new-tags) ERR-MALFORMED-IDENTIFIER)

    ;; Apply metadata updates
    (map-set artifact-vault-storage
      { artifact-id: artifact-id }
      (merge current-record { 
        identifier-name: new-name, 
        power-level: new-power, 
        metadata-description: new-description, 
        category-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; Artifact removal operation
(define-public (remove-artifact-record (artifact-id uint))
  (let
    (
      (record-data (unwrap! (map-get? artifact-vault-storage { artifact-id: artifact-id }) ERR-ARTIFACT-NOT-FOUND))
    )
    (asserts! (artifact-record-exists artifact-id) ERR-ARTIFACT-NOT-FOUND)
    (asserts! (is-eq (get guardian-principal record-data) tx-sender) ERR-INSUFFICIENT-PRIVILEGES)

    ;; Execute artifact record deletion
    (map-delete artifact-vault-storage { artifact-id: artifact-id })
    (ok true)
  )
)

