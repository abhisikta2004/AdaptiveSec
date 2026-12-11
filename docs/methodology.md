# Methodology

## Sensitivity labels

The Enron corpus has no sensitivity labels. The preprocessor writes a prototype suggestion and sets `is_verified` to false. Suggestions are produced by word-boundary phrases:

- Restricted: social security, SSN, password, passphrase, private key, secret key, bank account, routing number, credit card, wire transfer, seed phrase.
- Confidential: salary, compensation, acquisition, merger, attorney, privileged, confidential, board minutes, non-public.
- Internal: standup, sprint backlog, project plan, staff only, internal only.
- Otherwise the prototype says public.

The first matching group wins. The dashboard states that this is not ground truth. Training queries require `is_verified` and a label in the four-class set. `suggested_label` is never the target.

Near-duplicate detection uses a 64-bit SimHash and a Hamming distance of at most 3 inside a band of the top 16 bits. It marks a review pointer. It does not delete the message and does not copy a label from the neighbor.

The product classifier is TF-IDF (word unigrams and bigrams) and a Random Forest with `class_weight="balanced_subsample"`. Holdout is `GroupShuffleSplit` when near-duplicate groups exist, otherwise a stratified split. Probabilities are sigmoid-calibrated with three folds only when the training frame has at least 60 rows and each class has at least eight rows. Otherwise the stored probabilities are vote fractions and `probabilities_calibrated` is false.

If training is refused, the API keeps using the prototype and labels the source `rule_prototype`.

## Authentication risk

The RBA CSV is read in chunks. Events are ordered by login timestamp. For each user, features at an event use only that user’s previous events: counts, failure counts, seen device and browser, and whether the country was seen before. The current event updates the state after the feature row is emitted.

The target column is `Is Account Takeover`. User id is a grouping key, not a model feature. Raw IP addresses and user-agent strings are not in the output columns.

The split is chronological: 70 percent train, 10 percent calibration, 20 percent test, without shuffling. Class imbalance uses XGBoost `scale_pos_weight` computed on the training slice. The model is `XGBClassifier` with the histogram tree method on CPU. The decision threshold is the value that maximizes F1 on the calibration slice. Isotonic calibration runs only when that slice has both classes and at least two positives. Reported metrics are precision, recall, F1, PR-AUC, and false-positive rate. The training script writes those metrics next to the model. It does not fill them in when training did not run.

## Uncertainty

For a probability vector with `k` classes, uncertainty uses the normalized entropy `H / log(k)`, the maximum probability, and the gap between the top two probabilities. The estimate is uncertain when there is no distribution, or when entropy is at least 0.55, or the maximum probability is below 0.55, or the margin is below 0.15. These cutoffs are design parameters stored in policy configuration. They are not presented as optimal.

An uncalibrated but peaked distribution is not forced to uncertain. The explanation says the probabilities are uncalibrated. The keyword prototype is forced uncertain because it has no probability distribution.

## Policy

Candidate policies:

| Policy | AES | Tier | MFA | Maximum share |
| --- | --- | --- | --- | --- |
| `p_standard_128` | 128 | standard | no | internal |
| `p_internal_128` | 128 | internal | no | internal |
| `p_internal_256` | 256 | internal | no | internal |
| `p_confidential_256` | 256 | confidential | no | named |
| `p_confidential_256_mfa` | 256 | confidential | yes | named |
| `p_restricted_256_mfa` | 256 | restricted | yes | owner |

Floors:

- Public: AES-128, standard tier.
- Internal: AES-128, internal tier.
- Confidential: AES-256, confidential tier, named grants.
- Restricted: AES-256, restricted tier, MFA, owner only.
- Unknown risk raises the floor to at least internal.
- Risk at or above 0.85 raises the floor to at least confidential.
- Risk at or above 0.70 requires MFA.
- `confidential_handling` and `restricted_handling` raise the floor to those classes.

The live path then applies the one-level uncertainty upgrade before the floors. The optimizer rejects candidates below any floor and picks the minimum estimated cost. Review is recorded on the decision. The review cost is added to every candidate when review is mandatory, so it does not change which feasible policy wins.

The static baseline used only in the benchmark is AES-256-GCM at the confidential tier, without MFA, and it ignores the prediction.

Share scope is a cap on grants the owner may create. It is not an automatic access-control list for every employee.

## What is not claimed

The optimizer is a constrained selection rule for this demonstration. This repository does not claim that the rule is new, or that it improves a metric, unless a specific run’s CSV shows that measurement. Compare approaches by reading `results/benchmark_summary.csv` after you run the harness.
