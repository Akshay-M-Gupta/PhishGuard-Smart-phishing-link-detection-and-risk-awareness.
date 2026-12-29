from django.urls import path
from analysisapp import views

urlpatterns = [
    path("", views.index, name="home"),
    path("health/", views.health, name="health"),
    path("demo/start/", views.demo_start, name="demo_start"),
    path("demo/reset/", views.demo_reset, name="demo_reset"),
    path("scan/<int:scan_id>/report.pdf", views.scan_pdf, name="scan_pdf"),
    path("history/export.csv", views.history_csv, name="history_csv"),
    path("dataset/", views.dataset_explorer, name="dataset"),
    path("methodology/", views.methodology, name="methodology"),
    path("api/v1/models", views.api_models, name="api_models"),
    path("api/v1/analyze", views.api_analyze, name="api_analyze"),
]
