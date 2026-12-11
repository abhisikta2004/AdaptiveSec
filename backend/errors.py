"""Application errors that routers turn into HTTP responses."""

from __future__ import annotations


class AppError(Exception):
    def __init__(self, detail: str, status_code: int = 400):
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code
