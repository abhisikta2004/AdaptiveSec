# Experimental results

Every number below was written by `benchmarks/paper_eval.py` during this run. A cell marked NOT AVAILABLE was not measured. Suggested Enron labels were not used as ground truth. The older files `results/benchmark_summary.csv` and `results/figures/under_classification.png` come from the synthetic fixture in `benchmarks/evaluate.py` and are not tables in this document.

## Experimental environment

- Operating system: macOS-13.2.1-arm64-arm-64bit
- CPU: Apple M2
- RAM: 8.00 GiB (8589934592 bytes)
- Python: 3.12.0 (CPython)
- Packages: {"cryptography": "50.0.2", "xgboost": "3.4.1", "scikit-learn": "1.9.1", "numpy": "2.5.5", "minio": "7.2.20"}
- Timer: `time.perf_counter`
- Timed repetitions: 20, after 2 warm-up runs excluded from the mean and standard deviation
- File sizes: 100 KB is 100*1024 bytes. 1 MB and larger sizes are powers of 1024.
- Throughput: MB/s uses 10^6 bytes per MB and the mean encryption time.
- Standard deviation is the sample standard deviation with divisor n−1.

## What was available

- Saved TF-IDF / Random Forest artifacts: False
- Saved XGBoost artifacts: True
- Preprocessed RBA feature table: True
- Verified Enron holdout: False. The annotation table has no verified rows, and enron_annotation_reviewed.csv contains only empty human_label values with label_status Unverified. Suggested labels are not a test set.
- AES-128-GCM and AES-256-GCM: `security/crypto.py`, cryptography AESGCM.
- MinIO: the running local service used by `storage/minio_store.py`. The benchmark client used a 120 second read timeout so a large object was not cut off by the 5 second timeout in the product client.
- Static policy, rule prototype, and UASPO optimizer: implemented in `security/policy.py`.
- Labeled cases for the four-way policy comparison: not available.
- UASPO ablation study: not implemented on verified data.

## Dataset and split

The sensitivity experiment has no dataset size to report. Verified annotation rows in the application database: 0.

The risk feature table is the earliest 1,000,000 logins by timestamp from `rba-dataset.csv` (31,269,264 rows scanned). The saved model uses a chronological split: 70% train, 10% calibration, 20% test. This evaluation scores only that final 20% with the category maps stored in `models/risk.joblib`. The account-takeover column is the target and is not a model feature. User identifiers and raw IP addresses are not features. All 11 account-takeover rows in this prefix fall before the test cut, so the holdout has zero positive labels.

## Machine-learning results

| model | metric | value | status | n_test | n_positive |
| --- | --- | --- | --- | --- | --- |
| random_forest_tfidf | test_accuracy | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | macro_precision | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | macro_recall | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | macro_f1 | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | precision_public | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | recall_public | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | f1_public | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | precision_internal | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | recall_internal | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | f1_internal | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | precision_confidential | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | recall_confidential | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | f1_confidential | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | precision_restricted | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | recall_restricted | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | f1_restricted | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | confusion_matrix | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | brier_score | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| random_forest_tfidf | expected_calibration_error | NOT AVAILABLE | unavailable | NOT AVAILABLE | NOT AVAILABLE |
| xgboost_account_takeover | test_accuracy | 0.999515 | measured | 200000 | 0 |
| xgboost_account_takeover | positive_precision | 0 | measured | 200000 | 0 |
| xgboost_account_takeover | positive_recall | NOT AVAILABLE | undefined | 200000 | 0 |
| xgboost_account_takeover | positive_f1 | NOT AVAILABLE | undefined | 200000 | 0 |
| xgboost_account_takeover | roc_auc | NOT AVAILABLE | undefined | 200000 | 0 |
| xgboost_account_takeover | pr_auc | NOT AVAILABLE | undefined | 200000 | 0 |
| xgboost_account_takeover | brier_score | 7.37248e-05 | measured_one_class | 200000 | 0 |
| xgboost_account_takeover | expected_calibration_error | NOT AVAILABLE | undefined | 200000 | 0 |
| xgboost_account_takeover | confusion_tn | 199903 | measured | 200000 | 0 |
| xgboost_account_takeover | confusion_fp | 97 | measured | 200000 | 0 |
| xgboost_account_takeover | confusion_fn | 0 | measured | 200000 | 0 |
| xgboost_account_takeover | confusion_tp | 0 | measured | 200000 | 0 |
| xgboost_account_takeover | decision_threshold | 0.05 | measured | 200000 | 0 |
| xgboost_account_takeover | probabilities_calibrated | False | measured | 200000 | 0 |

The Random Forest rows are unavailable. The XGBoost accuracy and confusion counts are defined on an all-negative holdout. Positive recall, positive F1, ROC-AUC, and PR-AUC are undefined when the test slice contains no account-takeover row. A high accuracy on that slice is the share of benign logins left unflagged. It is not a detection result. Isotonic calibration was not fit because the calibration slice also contains no positive labels.

## Encryption

Each configuration encrypts and decrypts incompressible zero-filled buffers with the project AES-GCM functions. Every decrypted buffer matched the original. Key generation is outside the timed region. Nonce generation is inside `encrypt_aes_gcm` and is included.

| algorithm | size_label | size_bytes | repetitions | encrypt_ms_mean | encrypt_ms_std | decrypt_ms_mean | decrypt_ms_std | encryption_throughput_mb_s | decrypted_matches_original |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AES-128-GCM | 100 KB | 102400 | 20 | 0.0149251 | 0.00344555 | 0.0206812 | 0.0331014 | 6860.93 | True |
| AES-256-GCM | 100 KB | 102400 | 20 | 0.0165813 | 0.000864074 | 0.0155313 | 0.000335389 | 6175.65 | True |
| AES-128-GCM | 1 MB | 1048576 | 20 | 0.12354 | 0.00489568 | 0.121883 | 0.00396843 | 8487.77 | True |
| AES-256-GCM | 1 MB | 1048576 | 20 | 0.143188 | 0.00448649 | 0.141312 | 0.00623472 | 7323.09 | True |
| AES-128-GCM | 10 MB | 10485760 | 20 | 2.09054 | 0.479894 | 2.0661 | 0.800401 | 5015.82 | True |
| AES-256-GCM | 10 MB | 10485760 | 20 | 2.15253 | 0.276358 | 2.01408 | 0.323249 | 4871.37 | True |
| AES-128-GCM | 50 MB | 52428800 | 20 | 9.31256 | 0.750875 | 8.97615 | 1.30613 | 5629.9 | True |
| AES-256-GCM | 50 MB | 52428800 | 20 | 10.2939 | 0.672713 | 9.79696 | 0.522657 | 5093.21 | True |
| AES-128-GCM | 100 MB | 104857600 | 20 | 19.034 | 2.01876 | 18.295 | 3.15651 | 5508.96 | True |
| AES-256-GCM | 100 MB | 104857600 | 20 | 24.9063 | 10.8127 | 22.0898 | 7.06807 | 4210.08 | True |

## MinIO storage

Upload and download times are the MinIO object calls. Encryption and decryption are timed separately. Retrieval is the elapsed time from the start of the download through the end of decryption. Each object was removed after the check.

| size_label | status | encrypt_ms_mean | encrypt_ms_std | upload_ms_mean | upload_ms_std | download_ms_mean | download_ms_std | decrypt_ms_mean | decrypt_ms_std | retrieval_ms_mean | retrieval_ms_std | decrypted_matches_original |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 100 KB | measured | 0.0299125 | 0.0130837 | 3.86283 | 1.69674 | 1.40239 | 0.48758 | 0.0471916 | 0.0460179 | 1.44959 | 0.510347 | True |
| 1 MB | measured | 0.239058 | 0.146864 | 12.6417 | 4.12599 | 5.8087 | 0.555435 | 0.357015 | 0.246402 | 6.16572 | 0.588561 | True |
| 10 MB | measured | 2.56287 | 0.466511 | 74.3996 | 27.3363 | 50.3543 | 14.7889 | 4.04339 | 1.30595 | 54.3977 | 14.5029 | True |
| 50 MB | measured | 14.4115 | 3.80829 | 303.666 | 30.3747 | 216.794 | 17.1735 | 22.9762 | 7.22823 | 239.77 | 16.5291 | True |
| 100 MB | measured | 36.9775 | 11.0861 | 578.775 | 53.4745 | 460.003 | 88.3863 | 47.1269 | 10.2016 | 507.13 | 94.2188 | True |

## Baseline comparison

The four research methods were not compared on held-out labeled files. Method C cannot run as a classifier because the sensitivity model is absent. Methods A, B, and the UASPO function can be called, and their decision-function times on one fixed unlabeled sentence are recorded below. Those times are not access-control outcomes. False approvals, false denials, under-classification, review rate, and mandatory violations are NOT AVAILABLE. No ablation of the uncertainty thresholds was run.

| method | measurement_status | unsafe_under_classification_rate | human_review_rate | false_access_approvals | false_access_denials | mandatory_policy_violations | policy_decision_latency_ms_mean | policy_decision_latency_ms_std | end_to_end_access_latency_ms_mean | key_management_overhead_ms_mean | key_management_overhead_ms_std |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| static_security_policy | unavailable | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | 0.00186231 | 0.000298931 | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE |
| rule_based_adaptive_policy | unavailable | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | 0.00733124 | 0.000500865 | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE |
| ml_adaptive_without_uncertainty | unavailable | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE |
| uaspo | unavailable | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | 0.0074751 | 0.000162996 | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE |
| shared_aes256_gcm_key_wrap | measured_microbenchmark | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | NOT AVAILABLE | 0.00382295 | 0.000239941 |

## Findings from the measurements that exist

- Sensitivity classification quality cannot be reported.
- On the RBA holdout that this model actually has, account-takeover detection metrics that need a positive test case are undefined. The confusion matrix is the measured result.
- AES-GCM time grows with file size. Compare the two key sizes only through the table above; both used the same buffers, repetitions, and machine.
- MinIO upload and download are separate from the cipher time. Retrieval includes both download and decryption.
- The policy optimizer and the three implemented decision functions were timed only as a microbenchmark. That does not show which policy is safer.

## Limitations

- There is no human-verified Enron test set. Keyword suggestions remain unverified.
- The risk model was trained on a timestamp-bounded prefix of one million logins, not the full RBA extract. The RBA features are synthetic and are not a production detector (Wiefling, Jørgensen, Thunem, and Lo Iacono, ACM TOPS 2022, doi:10.1145/3546069).
- Local application logins are outside that training distribution.
- The holdout and the calibration slice contain no positive labels, so the saved probability threshold was not chosen against later attacks.
- Encryption buffers are zero-filled. The timing is for the cipher, not for a corpus of enterprise documents.
- The MinIO client in this run allows 120 seconds for a read. The product client uses a 5 second read timeout.
- Policy-decision times use one sentence already classified by the keyword prototype. They exclude network, disk, and authorization.
- End-to-end access latency was not measured.
- Cost weights inside the optimizer are estimates and are not reported as measurements.
