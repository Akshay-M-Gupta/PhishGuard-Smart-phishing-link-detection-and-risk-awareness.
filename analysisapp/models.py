"""Database models for isolated scan history and demo session tracking."""
from django.db import models


class ScanRecord(models.Model):
    session_key = models.CharField(max_length=64, db_index=True)
    normalized_url = models.CharField(max_length=2048)
    domain = models.CharField(max_length=255, db_index=True)
    scheme = models.CharField(max_length=10)
    ml_probability = models.IntegerField()
    ml_model = models.CharField(max_length=64)
    connection_status = models.CharField(max_length=32)
    ssl_status = models.CharField(max_length=32)
    verdict = models.CharField(max_length=64)
    verdict_code = models.CharField(max_length=24, db_index=True)
    report_json = models.TextField()
    is_demo = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
