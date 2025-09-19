;; infinity-catalog-system

;; =========================================
;; Protocol Configuration and State Variables
;; =========================================

;; Registry master controller
(define-constant PROTOCOL_MASTER tx-sender)

;; System status indicators
(define-constant ERR_UNAUTHORIZED_ACCESS (err u405))
(define-constant ERR_ARTIFACT_NOT_FOUND (err u404))
(define-constant ERR_DUPLICATE_ARTIFACT (err u409))
(define-constant ERR_INVALID_METADATA_FORMAT (err u422))
(define-constant ERR_INVALID_SIZE_PARAMETERS (err u400))
(define-constant ERR_INVALID_RECIPIENT (err u403))
(define-constant ERR_SYSTEM_LOCKED_OPERATION (err u423))
(define-constant ERR_ACCESS_DENIED (err u401))

;; Global artifact counter tracking
(define-data-var global-artifact-counter uint u0)

;; Access control mapping for artifact visibility
(define-map access-control-registry
  { artifact-id: uint, authorized-user: principal }
  { access-granted: bool }
)

;; Primary artifact storage database
(define-map artifact-storage-vault
  { artifact-id: uint }
  {
    artifact-title: (string-ascii 64),
    creator: principal,
    size-metric: uint,
    creation-block: uint,
    description: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; =========================================
;; Internal Validation and Helper Functions
;; =========================================

;; Confirms artifact existence in the registry
(define-private (artifact-exists-check (artifact-id uint))
  (is-some (map-get? artifact-storage-vault { artifact-id: artifact-id }))
)

;; Verifies creator ownership of specific artifact
(define-private (validate-creator-ownership (artifact-id uint) (creator principal))
  (match (map-get? artifact-storage-vault { artifact-id: artifact-id })
    artifact-record (is-eq (get creator artifact-record) creator)
    false
  )
)

;; Extracts size metric from artifact record
(define-private (extract-artifact-size (artifact-id uint))
  (default-to u0 
    (get size-metric 
      (map-get? artifact-storage-vault { artifact-id: artifact-id })
    )
  )
)

;; Validates tag collection integrity
(define-private (verify-tag-collection-validity (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter verify-individual-tag tag-list)) (len tag-list))
  )
)

;; String length validation helper
(define-private (validate-string-boundaries (text-input (string-ascii 64)) (min-bound uint) (max-bound uint))
  (and 
    (>= (len text-input) min-bound)
    (<= (len text-input) max-bound)
  )
)

;; Individual tag format validator
(define-private (verify-individual-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Counter increment utility
(define-private (increment-artifact-counter)
  (let ((current-counter (var-get global-artifact-counter)))
    (var-set global-artifact-counter (+ current-counter u1))
    (ok current-counter)
  )
)

;; =========================================
;; Public Interface Functions
;; =========================================

;; Creates new artifact entry in the registry
(define-public (create-registry-artifact (artifact-title (string-ascii 64)) (size-metric uint) (description (string-ascii 128)) (tag-collection (list 10 (string-ascii 32))))
  (let
    (
      (next-artifact-id (+ (var-get global-artifact-counter) u1))
    )
    ;; Pre-creation validation checks
    (asserts! (and (> (len artifact-title) u0) (< (len artifact-title) u65)) ERR_INVALID_METADATA_FORMAT)
    (asserts! (and (> size-metric u0) (< size-metric u1000000000)) ERR_INVALID_SIZE_PARAMETERS)
    (asserts! (and (> (len description) u0) (< (len description) u129)) ERR_INVALID_METADATA_FORMAT)
    (asserts! (verify-tag-collection-validity tag-collection) ERR_INVALID_METADATA_FORMAT)

    ;; Insert artifact into storage vault
    (map-insert artifact-storage-vault
      { artifact-id: next-artifact-id }
      {
        artifact-title: artifact-title,
        creator: tx-sender,
        size-metric: size-metric,
        creation-block: block-height,
        description: description,
        tag-collection: tag-collection
      }
    )

    ;; Grant default access to creator
    (map-insert access-control-registry
      { artifact-id: next-artifact-id, authorized-user: tx-sender }
      { access-granted: true }
    )

    ;; Update global counter
    (var-set global-artifact-counter next-artifact-id)
    (ok next-artifact-id)
  )
)

;; Fetches artifact description metadata
(define-public (fetch-artifact-description (artifact-id uint))
  (let
    (
      (artifact-record (unwrap! (map-get? artifact-storage-vault { artifact-id: artifact-id }) ERR_ARTIFACT_NOT_FOUND))
    )
    (ok (get description artifact-record))
  )
)

;; Validates user access permissions for artifact
(define-public (check-user-access-rights (artifact-id uint) (user-principal principal))
  (let
    (
      (access-entry (map-get? access-control-registry { artifact-id: artifact-id, authorized-user: user-principal }))
    )
    (ok (is-some access-entry))
  )
)

;; Returns tag collection count for artifact
(define-public (get-artifact-tag-count (artifact-id uint))
  (let
    (
      (artifact-record (unwrap! (map-get? artifact-storage-vault { artifact-id: artifact-id }) ERR_ARTIFACT_NOT_FOUND))
    )
    (ok (len (get tag-collection artifact-record)))
  )
)

;; Validates artifact title format compliance
(define-public (validate-title-format (artifact-title (string-ascii 64)))
  (ok (and (> (len artifact-title) u0) (<= (len artifact-title) u64)))
)

;; Transfers artifact ownership to new creator
(define-public (transfer-artifact-ownership (artifact-id uint) (new-creator principal))
  (let
    (
      (artifact-record (unwrap! (map-get? artifact-storage-vault { artifact-id: artifact-id }) ERR_ARTIFACT_NOT_FOUND))
    )
    (asserts! (artifact-exists-check artifact-id) ERR_ARTIFACT_NOT_FOUND)
    (asserts! (is-eq (get creator artifact-record) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    ;; Execute ownership transfer
    (map-set artifact-storage-vault
      { artifact-id: artifact-id }
      (merge artifact-record { creator: new-creator })
    )
    (ok true)
  )
)

;; Updates complete artifact metadata record
(define-public (update-artifact-metadata (artifact-id uint) (new-title (string-ascii 64)) (new-size uint) (new-description (string-ascii 128)) (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (artifact-record (unwrap! (map-get? artifact-storage-vault { artifact-id: artifact-id }) ERR_ARTIFACT_NOT_FOUND))
    )
    ;; Permission and format validation
    (asserts! (artifact-exists-check artifact-id) ERR_ARTIFACT_NOT_FOUND)
    (asserts! (is-eq (get creator artifact-record) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (and (> (len new-title) u0) (< (len new-title) u65)) ERR_INVALID_METADATA_FORMAT)
    (asserts! (and (> new-size u0) (< new-size u1000000000)) ERR_INVALID_SIZE_PARAMETERS)
    (asserts! (and (> (len new-description) u0) (< (len new-description) u129)) ERR_INVALID_METADATA_FORMAT)
    (asserts! (verify-tag-collection-validity new-tags) ERR_INVALID_METADATA_FORMAT)

    ;; Execute metadata update operation
    (map-set artifact-storage-vault
      { artifact-id: artifact-id }
      (merge artifact-record { 
        artifact-title: new-title, 
        size-metric: new-size, 
        description: new-description, 
        tag-collection: new-tags 
      })
    )
    (ok true)
  )
)

;; Permanently removes artifact from registry
(define-public (remove-registry-artifact (artifact-id uint))
  (let
    (
      (artifact-record (unwrap! (map-get? artifact-storage-vault { artifact-id: artifact-id }) ERR_ARTIFACT_NOT_FOUND))
    )
    (asserts! (artifact-exists-check artifact-id) ERR_ARTIFACT_NOT_FOUND)
    (asserts! (is-eq (get creator artifact-record) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    ;; Execute permanent removal
    (map-delete artifact-storage-vault { artifact-id: artifact-id })
    (ok true)
  )
)

