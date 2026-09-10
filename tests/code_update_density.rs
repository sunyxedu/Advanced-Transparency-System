//! Finite algebra checks for the scoped update-density argument in
//! docs/CODE_COMMITMENT_RESEARCH.md. F_17 is a tiny test field, not a cryptographic
//! parameter choice. No PCS, prover, or verifier is implemented here.

const P: u64 = 17;

fn pow(mut a: u64, mut exponent: u64) -> u64 {
    let mut out = 1;
    while exponent != 0 {
        if exponent & 1 != 0 {
            out = out * a % P;
        }
        a = a * a % P;
        exponent >>= 1;
    }
    out
}

fn evaluate(coefficients: &[u64], x: u64) -> u64 {
    coefficients
        .iter()
        .rev()
        .fold(0, |acc, c| (acc * x + c) % P)
}

// Direct Lagrange evaluation: the first k output positions equal the k inputs.
fn systematic(values: &[u64], length: usize) -> Vec<u64> {
    assert!(values.len() <= length && length < P as usize);
    (0..length)
        .map(|x| {
            values.iter().enumerate().fold(0, |sum, (j, value)| {
                let mut numerator = 1;
                let mut denominator = 1;
                for k in 0..values.len() {
                    if k != j {
                        numerator = numerator * (x as u64 + P - k as u64) % P;
                        denominator = denominator * (j as u64 + P - k as u64) % P;
                    }
                }
                assert_ne!(denominator, 0);
                (sum + value * numerator * pow(denominator, P - 2)) % P
            })
        })
        .collect()
}

#[test]
fn exhaustive_small_rs_codes_have_the_predicted_minimum_distance() {
    for k in 1..=3 {
        let length = 2 * k;
        let mut minimum_weight = length;
        // Enumerate every nonzero polynomial of degree less than k over F_17.
        for mut identifier in 1..P.pow(k as u32) {
            let coefficients: Vec<_> = (0..k)
                .map(|_| {
                    let value = identifier % P;
                    identifier /= P;
                    value
                })
                .collect();
            let weight = (0..length)
                .filter(|x| evaluate(&coefficients, *x as u64) != 0)
                .count();
            assert!(weight > length - k);
            minimum_weight = minimum_weight.min(weight);
        }
        assert_eq!(minimum_weight, length - k + 1);
    }
}

#[test]
fn every_nonzero_single_slot_update_changes_distance_many_symbols() {
    for k in 1..=8 {
        let length = 2 * k;
        let original: Vec<_> = (0..k).map(|j| (j * j + 3 * j + 1) as u64 % P).collect();
        let encoded = systematic(&original, length);
        assert_eq!(&encoded[..k], original.as_slice());
        for index in 0..k {
            for delta in 1..P {
                let mut changed = original.clone();
                changed[index] = (changed[index] + delta) % P;
                let after = systematic(&changed, length);
                let differences: Vec<_> = after
                    .iter()
                    .zip(&encoded)
                    .map(|(a, b)| (a + P - b) % P)
                    .collect();
                let mut update = vec![0; k];
                update[index] = delta;
                assert_eq!(differences, systematic(&update, length));
                assert_eq!(
                    differences.iter().filter(|v| **v != 0).count(),
                    length - k + 1
                );
                assert_eq!(after[index], changed[index]);
            }
        }
    }
}

fn encode_columns(input: &[Vec<u64>], length: usize) -> Vec<Vec<u64>> {
    let columns = input[0].len();
    let mut output = vec![vec![0; columns]; length];
    for column in 0..columns {
        let values: Vec<_> = input.iter().map(|row| row[column]).collect();
        for (row, value) in systematic(&values, length).into_iter().enumerate() {
            output[row][column] = value;
        }
    }
    output
}

#[test]
fn interleaving_changes_many_rows_without_claiming_full_vector_distance() {
    for rows in 1..=8 {
        for columns in [1, 3, 8] {
            let length = 2 * rows;
            let input: Vec<Vec<_>> = (0..rows)
                .map(|i| (0..columns).map(|j| (i * columns + j) as u64 % P).collect())
                .collect();
            let encoded = encode_columns(&input, length);
            for i in 0..rows {
                for j in 0..columns {
                    let mut changed = input.clone();
                    changed[i][j] = (changed[i][j] + 5) % P;
                    let after = encode_columns(&changed, length);
                    let dirty_rows = after.iter().zip(&encoded).filter(|(a, b)| a != b).count();
                    let dirty_symbols = after
                        .iter()
                        .flatten()
                        .zip(encoded.iter().flatten())
                        .filter(|(a, b)| a != b)
                        .count();
                    assert_eq!(dirty_rows, length - rows + 1);
                    assert_eq!(dirty_symbols, dirty_rows);
                    assert_eq!(after.len() * columns, length * columns);
                    // A row-wise Merkle layout has one changed leaf per dirty
                    // row, even though only one symbol in each row changes.
                    assert!(dirty_rows > length / 2);
                }
            }
        }
    }
}
