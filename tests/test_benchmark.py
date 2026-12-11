def test_benchmark_writes_measured_synthetic_results(tmp_path):
    from benchmarks.evaluate import run_benchmark

    result = run_benchmark(tmp_path, n_per_class=4, seed=7)
    summary = {row["approach"]: row for row in result["summary"]}
    assert set(summary) == {
        "static_aes256_fixed",
        "rule_based_no_uncertainty",
        "ml_adaptive_no_uncertainty",
        "uncertainty_aware_optimizer",
    }
    for row in result["summary"]:
        assert row["label_source"] == "synthetic_generator"
        assert row["mean_encrypt_ms"] > 0
        assert row["mean_retrieve_ms"] > 0
        assert 0 <= row["unsafe_under_classification_rate"] <= 1
        assert 0 <= row["review_rate"] <= 1
    assert (tmp_path / "benchmark_definitions.json").is_file()
    assert "Not Enron" in (tmp_path / "benchmark_definitions.json").read_text()
    assert result["system"]["aes256_throughput_mb_s"] > 0
