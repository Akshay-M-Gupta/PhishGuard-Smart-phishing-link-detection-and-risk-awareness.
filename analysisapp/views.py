"""PhishGuard views, isolated demo scan history, REST API, Dataset Explorer & reports."""
from datetime import timedelta
import json
import secrets
import time
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from .dataset import COLUMN_DESCRIPTIONS, FEATURE_NAMES, load_metadata, query_records
from .forms import DemoForm
from .ml import study
from .models import ScanRecord
from .reports import build_history_csv, build_scan_pdf
from .security import analyze_url


_RATE_BUCKETS: dict[str, list[float]] = {}


def _rate_limited(key: str, limit: int = 35, window_sec: int = 60) -> bool:
    now = time.monotonic()
    hits = [t for t in _RATE_BUCKETS.get(key, []) if now - t < window_sec]
    if len(hits) >= limit:
        _RATE_BUCKETS[key] = hits
        return True
    hits.append(now)
    _RATE_BUCKETS[key] = hits
    return False


def _ensure_session_id(request) -> str:
    sid = request.session.get("pg_demo_sid")
    if not sid:
        sid = f"pg-{secrets.token_hex(8)}"
        request.session["pg_demo_sid"] = sid
    # Clean expired demo scan records older than 2 hours
    cutoff = timezone.now() - timedelta(hours=2)
    ScanRecord.objects.filter(is_demo=True, created_at__lt=cutoff).delete()
    return sid


def _save_scan(sid: str, report: dict, is_demo: bool = True) -> ScanRecord:
    return ScanRecord.objects.create(
        session_key=sid,
        normalized_url=report["normalized_url"],
        domain=report["domain"],
        scheme=report["scheme"],
        ml_probability=report["ml_probability"],
        ml_model=report["ml_model"],
        connection_status=report["connection_security"]["status"],
        ssl_status=report["ssl_status"]["status"],
        verdict=report["verdict"],
        verdict_code=report["verdict_code"],
        report_json=json.dumps(report),
        is_demo=is_demo,
    )


@require_GET
def health(request):
    return JsonResponse({"status": "ok", "app": "PhishGuard", "version": "2.0.0"})


@require_http_methods(["GET", "POST"])
def index(request):
    sid = _ensure_session_id(request)
    form = DemoForm(request.POST if request.method == "POST" else None)
    _, winner, scores, counts, _ = study()
    meta = load_metadata()
    result = None
    saved_record = None
    error_msg = None

    if request.method == "POST":
        ip = request.META.get("REMOTE_ADDR", "unknown")
        if _rate_limited(f"scan:{ip}"):
            error_msg = "Rate limit exceeded. Please wait a few seconds before scanning again."
        elif form.is_valid():
            try:
                result = analyze_url(form.cleaned_data["url"], allow_live_checks=True)
                saved_record = _save_scan(sid, result, is_demo=True)
            except ValueError as exc:
                error_msg = str(exc)

    q = request.GET.get("q", "").strip()
    verdict_filter = request.GET.get("verdict", "all")
    history_qs = ScanRecord.objects.filter(session_key=sid)
    if verdict_filter != "all":
        history_qs = history_qs.filter(verdict_code=verdict_filter)
    if q:
        history_qs = history_qs.filter(normalized_url__icontains=q)
    history = list(history_qs[:20])

    # Load latest scan into result panel if requested via ?scan_id=...
    scan_id = request.GET.get("scan_id")
    if not result and scan_id and scan_id.isdigit():
        rec = ScanRecord.objects.filter(id=int(scan_id), session_key=sid).first()
        if rec:
            result = json.loads(rec.report_json)
            saved_record = rec

    return render(
        request,
        "index.html",
        {
            "form": form,
            "result": result,
            "saved_record": saved_record,
            "error_msg": error_msg,
            "history": history,
            "q": q,
            "verdict_filter": verdict_filter,
            "winner": winner,
            "scores": scores,
            "counts": counts,
            "meta": meta,
        },
    )


@require_POST
def demo_start(request):
    sid = _ensure_session_id(request)
    # Seed one safe controlled baseline example in isolated session if empty
    if not ScanRecord.objects.filter(session_key=sid).exists():
        sample_report = analyze_url("https://example.org", allow_live_checks=False)
        _save_scan(sid, sample_report, is_demo=True)
    return redirect("home")


@require_POST
def demo_reset(request):
    sid = _ensure_session_id(request)
    ScanRecord.objects.filter(session_key=sid).delete()
    return redirect("home")


@require_GET
def scan_pdf(request, scan_id: int):
    sid = _ensure_session_id(request)
    rec = ScanRecord.objects.filter(id=scan_id, session_key=sid).first()
    if not rec:
        raise Http404("Scan record not found in your session.")
    pdf_bytes = build_scan_pdf(json.loads(rec.report_json))
    resp = HttpResponse(pdf_bytes, content_type="application/pdf")
    resp["Content-Disposition"] = f"attachment; filename=phishguard_scan_{rec.id}.pdf"
    return resp


@require_GET
def history_csv(request):
    sid = _ensure_session_id(request)
    records = ScanRecord.objects.filter(session_key=sid)[:100]
    resp = HttpResponse(build_history_csv(records), content_type="text/csv")
    resp["Content-Disposition"] = "attachment; filename=phishguard_scan_history.csv"
    return resp


@require_GET
def dataset_explorer(request):
    meta = load_metadata()
    q = request.GET.get("q", "").strip()
    label_filter = request.GET.get("label", "all")
    page = int(request.GET.get("page", "1") or 1)
    result = query_records(search=q, label_filter=label_filter, page=page, per_page=20)
    return render(
        request,
        "dataset.html",
        {
            "meta": meta,
            "columns": COLUMN_DESCRIPTIONS,
            "result": result,
            "q": q,
            "label_filter": label_filter,
        },
    )


@require_GET
def methodology(request):
    _, winner, scores, counts, _ = study()
    meta = load_metadata()
    return render(
        request,
        "methodology.html",
        {"winner": winner, "scores": scores, "counts": counts, "meta": meta, "features": FEATURE_NAMES},
    )


# ----------------------------
# JSON REST API
# ----------------------------

@require_GET
def api_models(request):
    _, winner, scores, counts, _ = study()
    meta = load_metadata()
    return JsonResponse(
        {
            "dataset": meta["name"],
            "source_url": meta["source_url"],
            "license": meta["license"],
            "selected_model": winner,
            "split": counts,
            "metrics": scores,
            "features": FEATURE_NAMES,
        }
    )


@csrf_exempt
@require_POST
def api_analyze(request):
    ip = request.META.get("REMOTE_ADDR", "unknown")
    if _rate_limited(f"api:{ip}", limit=40, window_sec=60):
        return JsonResponse({"error": "Rate limit exceeded"}, status=429)
    try:
        payload = json.loads(request.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return JsonResponse({"error": "Expected valid JSON body"}, status=400)
    if not isinstance(payload, dict) or "url" not in payload:
        return JsonResponse({"error": "Provide JSON field 'url'"}, status=400)
    allow_live = bool(payload.get("live_checks", True))
    try:
        report = analyze_url(str(payload["url"]), allow_live_checks=allow_live)
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse(report)
