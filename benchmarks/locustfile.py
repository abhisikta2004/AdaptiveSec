"""Locust workload. It does not invent results; run it against a live API.

Required environment variables: BENCH_USERNAME and BENCH_PASSWORD.
"""

from __future__ import annotations

import os

from locust import HttpUser, between, task


class EmployeeWorkload(HttpUser):
    wait_time = between(0.2, 1.0)

    def on_start(self):
        username = os.environ.get("BENCH_USERNAME")
        password = os.environ.get("BENCH_PASSWORD")
        if not username or not password:
            raise RuntimeError("Set BENCH_USERNAME and BENCH_PASSWORD before starting Locust.")
        response = self.client.post("/api/auth/login", json={"username": username, "password": password})
        response.raise_for_status()
        token = response.json()["token"]
        self.client.headers.update({"Authorization": f"Bearer {token}"})

    @task(3)
    def list_files(self):
        self.client.get("/api/files")

    @task(1)
    def upload_small_note(self):
        self.client.post(
            "/api/files",
            files={"upload": ("note.txt", b"The cafeteria newsletter announces a holiday lunch.", "text/plain")},
            data={"security_requirement": "auto"},
        )
