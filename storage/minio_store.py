"""MinIO ciphertext store. Object metadata does not include filenames or labels."""

from __future__ import annotations

import io

import urllib3
from minio import Minio

from storage.local_store import TIERS, StorageError, validate_object_key


class MinioCipherStore:
    name = "minio"

    def __init__(self, endpoint: str, access_key: str, secret_key: str, bucket: str, secure: bool):
        timeout = urllib3.Timeout(connect=1.5, read=5.0)
        http = urllib3.PoolManager(timeout=timeout, retries=False)
        self.client = Minio(endpoint, access_key=access_key, secret_key=secret_key, secure=secure, http_client=http)
        self.bucket = bucket

    def healthy(self) -> bool:
        try:
            if not self.client.bucket_exists(self.bucket):
                self.client.make_bucket(self.bucket)
            return True
        except Exception:
            return False

    def put(self, tier: str, file_id: str, data: bytes) -> str:
        if tier not in TIERS:
            raise StorageError("unknown storage tier")
        object_key = validate_object_key(f"{tier}/{file_id}.bin")
        if not self.healthy():
            raise StorageError("MinIO is not reachable")
        self.client.put_object(
            self.bucket,
            object_key,
            io.BytesIO(data),
            length=len(data),
            content_type="application/octet-stream",
        )
        return object_key

    def get(self, object_key: str) -> bytes:
        validate_object_key(object_key)
        response = self.client.get_object(self.bucket, object_key)
        try:
            return response.read()
        finally:
            response.close()
            response.release_conn()

    def delete(self, object_key: str) -> None:
        validate_object_key(object_key)
        self.client.remove_object(self.bucket, object_key)

    def statistics(self) -> dict:
        if not self.healthy():
            return {"reachable": False, "listing_truncated": False, "objects_listed": 0, "bytes_listed": 0, "by_tier": {}}
        by_tier = {tier: {"objects": 0, "bytes": 0} for tier in TIERS}
        listed = 0
        total = 0
        truncated = False
        for obj in self.client.list_objects(self.bucket, recursive=True):
            listed += 1
            if listed > 10000:
                truncated = True
                listed = 10000
                break
            size = int(obj.size or 0)
            total += size
            tier = (obj.object_name or "").split("/", 1)[0]
            if tier in by_tier:
                by_tier[tier]["objects"] += 1
                by_tier[tier]["bytes"] += size
        return {
            "reachable": True,
            "listing_truncated": truncated,
            "objects_listed": listed,
            "bytes_listed": total,
            "by_tier": by_tier,
        }
