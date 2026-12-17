from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def read(p): return (ROOT/p).read_text()
def test_uncertain_low_signal_counted():
    assert 'SessionRecord.predicted_label == "UNCERTAIN"' in read("apps/api/routes/stats.py")
def test_profile_unchanged_username_not_resent_or_revalidated():
    assert "username !== loadedUsername" in read("apps/web/public/dashboard.js")
    assert "payload.username.strip() != (user.username" in read("apps/api/routes/auth.py")
def test_traffic_tabs_filter_rows_and_benchmark_viewer_note():
    js=read("apps/web/public/dashboard.js"); html=read("apps/web/templates/dashboard.html")
    assert "row.dataset.label === filter" in js and "benchmark-viewer-note" in html
    assert "View only" in html and "st_..." in html and "Live SDK" in html
def test_palette_run_benchmark():
    assert "run benchmark experiments" in read("apps/web/public/dashboard-boot.js")
