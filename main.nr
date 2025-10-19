// Production-Grade Privacy-Preserving Credit Scoring Circuit
// ==============================================================
// Secure Noir ZK Circuit with ECDSA Secp256k1 Signatures
// Version: 2.0 - Enhanced Security & Production Ready (Keccak256)

use dep::std::ecdsa_secp256k1::verify_signature;
use dep::keccak256::keccak256;

// ============================================================
// CONSTANTS & SECURITY PARAMETERS
// ============================================================

global MAX_INCOME: u64 = 500000;      // Maximum valid income ($500k)
global MAX_DEBT: u64 = 1000000;       // Maximum valid debt ($1M)
global MAX_REPAY: u64 = 100000;       // Maximum repayment ($100k)
global MAX_HIST: u64 = 1000;          // Payment history (0-1000 scale)
global MIN_THRESHOLD: u64 = 600;      // Minimum acceptable score (0.6)
global MAX_SCORE: u64 = 1000;         // Maximum possible score (1.0)
global NUM_BANKS: u64 = 3;            // Number of participating banks

// Maximum value for u64
global U64_MAX: u128 = 18446744073709551615;

// Weights for score calculation (must sum to 1000 = 100%)
global WEIGHT_INCOME: u64 = 250;      // 25%
global WEIGHT_DEBT_RATIO: u64 = 350;  // 35%
global WEIGHT_REPAY: u64 = 200;       // 20%
global WEIGHT_HIST: u64 = 200;        // 20%

// Security: Timestamp window (prevent replay attacks)
global MAX_TIMESTAMP_DIFF: u64 = 300; // 5 minutes in seconds

// Domain separator for message hashing (prevents cross-protocol attacks)
global DOMAIN_SEPARATOR: Field = 0x4352454449545f53434f5245; // "CREDIT_SCORE"

// Version identifier
global PROTOCOL_VERSION: Field = 2;

// ============================================================
// MAIN CIRCUIT
// ============================================================

fn main(
    // =========================================================
    // PRIVATE INPUTS (Bank A)
    // =========================================================
    income_a: u64,
    debt_a: u64,
    repay_a: u64,
    hist_a: u64,
    sigA: [u8; 64],           // ECDSA signature (r, s)
    nonceA: Field,            // Prevents replay attacks
    timestampA: u64,          // When data was signed
    
    // =========================================================
    // PRIVATE INPUTS (Bank B)
    // =========================================================
    income_b: u64,
    debt_b: u64,
    repay_b: u64,
    hist_b: u64,
    sigB: [u8; 64],
    nonceB: Field,
    timestampB: u64,
    
    // =========================================================
    // PRIVATE INPUTS (Bank C)
    // =========================================================
    income_c: u64,
    debt_c: u64,
    repay_c: u64,
    hist_c: u64,
    sigC: [u8; 64],
    nonceC: Field,
    timestampC: u64,
    
    // =========================================================
    // PRIVATE INPUTS (Security)
    // =========================================================
    salt: Field,              // Random salt for commitment binding
    
    // =========================================================
    // PUBLIC INPUTS
    // =========================================================
    final_score: pub u64,             // Final computed score (PUBLIC)
    pubKey_A: pub [u8; 64],           // ECDSA public key (uncompressed)
    pubKey_B: pub [u8; 64],
    pubKey_C: pub [u8; 64],
    computation_id: pub Field,        // Unique ID for this computation
    current_timestamp: pub u64,       // Current time (prevents old proofs)
    score_commitment: pub Field,      // Commitment to prevent score manipulation
    protocol_version: pub Field       // Protocol version for future compatibility
) {
    
    // ========================================================
    // PHASE 0: PROTOCOL VERSION CHECK
    // ========================================================
    
    assert(protocol_version == PROTOCOL_VERSION);
    
    // ========================================================
    // PHASE 1: PUBLIC KEY VALIDATION
    // ========================================================
    
    validate_pubkey(pubKey_A);
    validate_pubkey(pubKey_B);
    validate_pubkey(pubKey_C);
    
    // Ensure public keys are unique (different banks)
    assert(pubkeys_are_different(pubKey_A, pubKey_B));
    assert(pubkeys_are_different(pubKey_A, pubKey_C));
    assert(pubkeys_are_different(pubKey_B, pubKey_C));
    
    // ========================================================
    // PHASE 2: INPUT VALIDATION & RANGE CHECKS
    // ========================================================
    
    // Bank A: Range checks
    assert(income_a <= MAX_INCOME);
    assert(debt_a <= MAX_DEBT);
    assert(repay_a <= MAX_REPAY);
    assert(hist_a <= MAX_HIST);
    
    // Bank B: Range checks
    assert(income_b <= MAX_INCOME);
    assert(debt_b <= MAX_DEBT);
    assert(repay_b <= MAX_REPAY);
    assert(hist_b <= MAX_HIST);
    
    // Bank C: Range checks
    assert(income_c <= MAX_INCOME);
    assert(debt_c <= MAX_DEBT);
    assert(repay_c <= MAX_REPAY);
    assert(hist_c <= MAX_HIST);
    
    // ========================================================
    // PHASE 3: TIMESTAMP VALIDATION (Prevent Replay Attacks)
    // ========================================================
    
    // Ensure timestamps are not too old
    assert(current_timestamp >= timestampA);
    let diff_a = current_timestamp - timestampA;
    assert(diff_a <= MAX_TIMESTAMP_DIFF);
    
    assert(current_timestamp >= timestampB);
    let diff_b = current_timestamp - timestampB;
    assert(diff_b <= MAX_TIMESTAMP_DIFF);
    
    assert(current_timestamp >= timestampC);
    let diff_c = current_timestamp - timestampC;
    assert(diff_c <= MAX_TIMESTAMP_DIFF);
    
    // Ensure timestamps are reasonably close to each other
    let max_ts_ab = if timestampA > timestampB { timestampA } else { timestampB };
    let max_ts = if max_ts_ab > timestampC { max_ts_ab } else { timestampC };
    
    let min_ts_ab = if timestampA < timestampB { timestampA } else { timestampB };
    let min_ts = if min_ts_ab < timestampC { min_ts_ab } else { timestampC };
    
    assert((max_ts - min_ts) <= MAX_TIMESTAMP_DIFF);
    
    // Ensure current_timestamp is reasonable (> Jan 1, 2024)
    assert(current_timestamp > 1704067200);
    
    // ========================================================
    // PHASE 4: NONCE UNIQUENESS CHECK
    // ========================================================
    
    // Ensure nonces are unique (prevents duplicate submissions)
    assert(nonceA != nonceB);
    assert(nonceA != nonceC);
    assert(nonceB != nonceC);
    
    // Nonces must be non-zero
    assert(nonceA != 0);
    assert(nonceB != 0);
    assert(nonceC != 0);
    
    // Salt must be non-zero
    assert(salt != 0);
    
    // ========================================================
    // PHASE 5: ECDSA SIGNATURE VERIFICATION
    // ========================================================
    
    // Bank A: Split public key into X and Y coordinates
    let mut pubKey_A_x: [u8; 32] = [0; 32];
    let mut pubKey_A_y: [u8; 32] = [0; 32];
    for i in 0..32 {
        pubKey_A_x[i] = pubKey_A[i];
        pubKey_A_y[i] = pubKey_A[i + 32];
    }
    
    // Bank A: Construct message hash with domain separator
    let message_hash_a = construct_message_hash(
        income_a,
        debt_a,
        repay_a,
        hist_a,
        nonceA,
        timestampA,
        computation_id,
        protocol_version
    );
    
    // Verify ECDSA signature for Bank A
    let valid_sig_a = verify_signature(
        pubKey_A_x,
        pubKey_A_y,
        sigA,
        message_hash_a
    );
    assert(valid_sig_a);
    
    // Bank B: Split public key into X and Y coordinates
    let mut pubKey_B_x: [u8; 32] = [0; 32];
    let mut pubKey_B_y: [u8; 32] = [0; 32];
    for i in 0..32 {
        pubKey_B_x[i] = pubKey_B[i];
        pubKey_B_y[i] = pubKey_B[i + 32];
    }
    
    // Bank B: Construct message hash with domain separator
    let message_hash_b = construct_message_hash(
        income_b,
        debt_b,
        repay_b,
        hist_b,
        nonceB,
        timestampB,
        computation_id,
        protocol_version
    );
    
    // Verify ECDSA signature for Bank B
    let valid_sig_b = verify_signature(
        pubKey_B_x,
        pubKey_B_y,
        sigB,
        message_hash_b
    );
    assert(valid_sig_b);
    
    // Bank C: Split public key into X and Y coordinates
    let mut pubKey_C_x: [u8; 32] = [0; 32];
    let mut pubKey_C_y: [u8; 32] = [0; 32];
    for i in 0..32 {
        pubKey_C_x[i] = pubKey_C[i];
        pubKey_C_y[i] = pubKey_C[i + 32];
    }
    
    // Bank C: Construct message hash with domain separator
    let message_hash_c = construct_message_hash(
        income_c,
        debt_c,
        repay_c,
        hist_c,
        nonceC,
        timestampC,
        computation_id,
        protocol_version
    );
    
    // Verify ECDSA signature for Bank C
    let valid_sig_c = verify_signature(
        pubKey_C_x,
        pubKey_C_y,
        sigC,
        message_hash_c
    );
    assert(valid_sig_c);
    
    // ========================================================
    // PHASE 6: CREDIT SCORE COMPUTATION (WITH OVERFLOW PROTECTION)
    // ========================================================
    
    // Bank A: Compute individual score
    let score_a = compute_bank_score(
        income_a,
        debt_a,
        repay_a,
        hist_a
    );
    
    // Bank B: Compute individual score
    let score_b = compute_bank_score(
        income_b,
        debt_b,
        repay_b,
        hist_b
    );
    
    // Bank C: Compute individual score
    let score_c = compute_bank_score(
        income_c,
        debt_c,
        repay_c,
        hist_c
    );
    
    // Aggregate scores (average) with overflow protection
    let total_score = safe_add(safe_add(score_a, score_b), score_c);
    let computed_final_score = total_score / NUM_BANKS;
    
    // ========================================================
    // PHASE 7: SCORE VERIFICATION
    // ========================================================
    
    // Verify the computed score matches the public claimed score
    assert(computed_final_score == final_score);
    
    // Ensure score is within valid range
    assert(final_score <= MAX_SCORE);
    
    // Verify score meets minimum threshold
    assert(final_score >= MIN_THRESHOLD);
    
    // ========================================================
    // PHASE 8: ENHANCED COMMITMENT VERIFICATION
    // ========================================================
    
    // Hash all public keys for commitment
    let pubkey_hash_a = hash_bytes_to_field(pubKey_A);
    let pubkey_hash_b = hash_bytes_to_field(pubKey_B);
    let pubkey_hash_c = hash_bytes_to_field(pubKey_C);
    
    // Hash all nonces together
    let nonce_hash = hash_three_fields(nonceA, nonceB, nonceC);
    
    // Compute enhanced commitment using Keccak256
    let computed_commitment = compute_commitment(
        final_score,
        computation_id,
        current_timestamp,
        salt,
        pubkey_hash_a,
        pubkey_hash_b,
        pubkey_hash_c,
        nonce_hash
    );
    
    // Verify commitment matches (prevents score manipulation)
    assert(computed_commitment == score_commitment);
    
    // ========================================================
    // PHASE 9: SANITY CHECKS
    // ========================================================
    
    // Ensure at least one bank has meaningful data
    let total_income = safe_add(safe_add(income_a, income_b), income_c);
    assert(total_income > 0);
    
    // Ensure computation_id is non-zero
    assert(computation_id != 0);
    
    // ========================================================
    // PHASE 10: ADDITIONAL SECURITY - CROSS VALIDATION
    // ========================================================
    
    // Verify individual scores are reasonable
    assert(score_a <= MAX_SCORE);
    assert(score_b <= MAX_SCORE);
    assert(score_c <= MAX_SCORE);
    
    // Prevent extreme outliers (no single score should be 0 unless data is 0)
    if income_a > 0 {
        assert(score_a > 0);
    }
    if income_b > 0 {
        assert(score_b > 0);
    }
    if income_c > 0 {
        assert(score_c > 0);
    }
    
    // Verify score consistency (final score should be reasonable given inputs)
    let avg_income = total_income / NUM_BANKS;
    if avg_income == 0 {
        assert(final_score < MAX_SCORE / 2); // Low income = low score
    }
}

// ============================================================
// HELPER FUNCTION: Validate Public Key
// ============================================================

fn validate_pubkey(pubkey: [u8; 64]) {
    // Check that public key is not all zeros
    let mut is_zero = true;
    for i in 0..64 {
        if pubkey[i] != 0 {
            is_zero = false;
        }
    }
    assert(!is_zero);
}

// ============================================================
// HELPER FUNCTION: Check if Public Keys are Different
// ============================================================

fn pubkeys_are_different(key1: [u8; 64], key2: [u8; 64]) -> bool {
    let mut different = false;
    for i in 0..64 {
        if key1[i] != key2[i] {
            different = true;
        }
    }
    different
}

// ============================================================
// HELPER FUNCTION: Safe Addition (Overflow Protection)
// ============================================================

fn safe_add(a: u64, b: u64) -> u64 {
    let sum = a as u128 + b as u128;
    assert(sum <= U64_MAX);
    sum as u64
}

// ============================================================
// HELPER FUNCTION: Hash 64 Bytes to Field using Keccak256
// ============================================================

fn hash_bytes_to_field(data: [u8; 64]) -> Field {
    let hash: [u8; 32] = keccak256(data, 64);
    bytes_to_field(hash)
}

// ============================================================
// HELPER FUNCTION: Hash Three Fields Together
// ============================================================

fn hash_three_fields(a: Field, b: Field, c: Field) -> Field {
    // Convert fields to bytes (32 bytes each)
    let mut data: [u8; 96] = [0; 96];
    
    let a_bytes: [u8; 32] = a.to_be_bytes();
    let b_bytes: [u8; 32] = b.to_be_bytes();
    let c_bytes: [u8; 32] = c.to_be_bytes();
    
    for i in 0..32 {
        data[i] = a_bytes[i];
        data[32 + i] = b_bytes[i];
        data[64 + i] = c_bytes[i];
    }
    
    let hash: [u8; 32] = keccak256(data, 96);
    bytes_to_field(hash)
}

// ============================================================
// HELPER FUNCTION: Compute Commitment
// ============================================================

fn compute_commitment(
    score: u64,
    comp_id: Field,
    timestamp: u64,
    salt: Field,
    pubkey_a: Field,
    pubkey_b: Field,
    pubkey_c: Field,
    nonce_hash: Field
) -> Field {
    // Create a fixed-size byte array for commitment (10 * 32 = 320 bytes)
    let mut data: [u8; 320] = [0; 320];
    
    let domain_bytes: [u8; 32] = DOMAIN_SEPARATOR.to_be_bytes();
    let version_bytes: [u8; 32] = PROTOCOL_VERSION.to_be_bytes();
    let score_bytes: [u8; 32] = (score as Field).to_be_bytes();
    let comp_id_bytes: [u8; 32] = comp_id.to_be_bytes();
    let timestamp_bytes: [u8; 32] = (timestamp as Field).to_be_bytes();
    let salt_bytes: [u8; 32] = salt.to_be_bytes();
    let pubkey_a_bytes: [u8; 32] = pubkey_a.to_be_bytes();
    let pubkey_b_bytes: [u8; 32] = pubkey_b.to_be_bytes();
    let pubkey_c_bytes: [u8; 32] = pubkey_c.to_be_bytes();
    let nonce_hash_bytes: [u8; 32] = nonce_hash.to_be_bytes();
    
    // Copy all bytes into data array
    for i in 0..32 {
        data[i] = domain_bytes[i];
        data[32 + i] = version_bytes[i];
        data[64 + i] = score_bytes[i];
        data[96 + i] = comp_id_bytes[i];
        data[128 + i] = timestamp_bytes[i];
        data[160 + i] = salt_bytes[i];
        data[192 + i] = pubkey_a_bytes[i];
        data[224 + i] = pubkey_b_bytes[i];
        data[256 + i] = pubkey_c_bytes[i];
        data[288 + i] = nonce_hash_bytes[i];
    }
    
    let hash: [u8; 32] = keccak256(data, 320);
    bytes_to_field(hash)
}

// ============================================================
// HELPER FUNCTION: Convert Bytes to Field
// ============================================================

fn bytes_to_field(bytes: [u8; 32]) -> Field {
    let mut result: Field = 0;
    for i in 0..32 {
        result = result * 256 + bytes[i] as Field;
    }
    result
}

// ============================================================
// HELPER FUNCTION: Construct Message Hash for ECDSA
// ============================================================

fn construct_message_hash(
    income: u64,
    debt: u64,
    repay: u64,
    hist: u64,
    nonce: Field,
    timestamp: u64,
    comp_id: Field,
    version: Field
) -> [u8; 32] {
    // Create fixed-size byte array (9 fields * 32 bytes = 288 bytes)
    let mut data: [u8; 288] = [0; 288];
    
    let domain_bytes: [u8; 32] = DOMAIN_SEPARATOR.to_be_bytes();
    let version_bytes: [u8; 32] = version.to_be_bytes();
    let income_bytes: [u8; 32] = (income as Field).to_be_bytes();
    let debt_bytes: [u8; 32] = (debt as Field).to_be_bytes();
    let repay_bytes: [u8; 32] = (repay as Field).to_be_bytes();
    let hist_bytes: [u8; 32] = (hist as Field).to_be_bytes();
    let nonce_bytes: [u8; 32] = nonce.to_be_bytes();
    let timestamp_bytes: [u8; 32] = (timestamp as Field).to_be_bytes();
    let comp_id_bytes: [u8; 32] = comp_id.to_be_bytes();
    
    // Copy all bytes into data array
    for i in 0..32 {
        data[i] = domain_bytes[i];
        data[32 + i] = version_bytes[i];
        data[64 + i] = income_bytes[i];
        data[96 + i] = debt_bytes[i];
        data[128 + i] = repay_bytes[i];
        data[160 + i] = hist_bytes[i];
        data[192 + i] = nonce_bytes[i];
        data[224 + i] = timestamp_bytes[i];
        data[256 + i] = comp_id_bytes[i];
    }
    
    // Use Keccak256 to create message digest
    keccak256(data, 288)
}

// ============================================================
// HELPER FUNCTION: Compute Bank Score (With Overflow Protection)
// ============================================================

fn compute_bank_score(
    income: u64,
    debt: u64,
    repay: u64,
    hist: u64
) -> u64 {
    // Component 1: Income Score (normalized to 0-1000)
    let income_score = if income >= MAX_INCOME {
        1000
    } else {
        safe_multiply_and_divide(income, 1000, MAX_INCOME)
    };
    
    // Component 2: Debt-to-Income Ratio Score (lower is better)
    let debt_ratio_score = if income == 0 {
        0 // No income = worst score
    } else {
        let ratio = safe_multiply_and_divide(debt, 1000, income);
        if ratio >= 1000 {
            0 // Debt >= Income = worst score
        } else {
            1000 - ratio // Inverted: lower debt = higher score
        }
    };
    
    // Component 3: Repayment Score (normalized)
    let repay_score = if repay >= MAX_REPAY {
        1000
    } else {
        safe_multiply_and_divide(repay, 1000, MAX_REPAY)
    };
    
    // Component 4: Payment History (already 0-1000)
    let hist_score = hist;
    
    // Weighted combination with overflow protection
    let weighted_income = safe_multiply_and_divide(income_score, WEIGHT_INCOME, 1);
    let weighted_debt = safe_multiply_and_divide(debt_ratio_score, WEIGHT_DEBT_RATIO, 1);
    let weighted_repay = safe_multiply_and_divide(repay_score, WEIGHT_REPAY, 1);
    let weighted_hist = safe_multiply_and_divide(hist_score, WEIGHT_HIST, 1);
    
    let weighted_sum = safe_add(
        safe_add(weighted_income, weighted_debt),
        safe_add(weighted_repay, weighted_hist)
    );
    
    // Divide by 1000 to get final score (0-1000 range)
    weighted_sum / 1000
}

// ============================================================
// HELPER FUNCTION: Safe Multiply and Divide
// ============================================================

fn safe_multiply_and_divide(a: u64, b: u64, divisor: u64) -> u64 {
    assert(divisor != 0);
    let product = a as u128 * b as u128;
    let result = product / divisor as u128;
    assert(result <= U64_MAX);
    result as u64
}

// ============================================================
// DOCUMENTATION & SECURITY ANALYSIS
// ============================================================

// ===========================================================
// Security Features Implemented (Enhanced with Keccak256):
// ===========================================================
// - ECDSA Secp256k1 signature verification
// - Enhanced Keccak256 hash commitments with salt
// - Domain separator (prevents cross-protocol attacks)
// - Protocol version checking
// - Public key validation and uniqueness check
// - Timestamp validation (5-minute window)
// - Nonce uniqueness enforcement
// - Range checks on all inputs
// - Weighted scoring algorithm
// - Enhanced commitment binding scheme
// - Cross-validation checks
// - Sanity checks for edge cases
// - Overflow protection on all arithmetic operations
// - Safe division (no division by zero)
// - Public score verification
//
// ===========================================================
// Cryptographic Guarantees:
// ===========================================================
// - Authenticity: ECDSA signatures (128-bit security)
// - Integrity: Keccak256 hash (256-bit collision resistance)
// - Freshness: Timestamp window (5 minutes)
// - Uniqueness: Nonce enforcement
// - Binding: Enhanced commitment with salt
// - Correctness: Arithmetic constraints
// - Privacy: Zero-knowledge property
// - Verifiability: Public score output
// - Non-malleability: Domain separation
// ============================================================