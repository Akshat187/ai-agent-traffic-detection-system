"""
Layer 4: Historical Trajectory Replay Detection Engine.
Identifies synthetic trajectory replay attacks using spatial similarity and Dynamic Time Warping.
"""

import math
from typing import List, Dict, Any, Tuple, Optional
from packages.core.dtw import (
    normalize_and_resample_trajectory,
    compute_bounding_box_aspect,
    compute_resampled_similarity,
)


def _trajectory_linearity_and_endpoints(mouse_events: List[Dict[str, Any]]) -> Tuple[float, Tuple[float, float, float, float]]:
    """Returns (straightness_ratio, (x0, y0, x1, y1)) for geometric linearity gating."""
    if not mouse_events or len(mouse_events) < 2:
        return 0.0, (0.0, 0.0, 0.0, 0.0)
    path_len = 0.0
    for i in range(1, len(mouse_events)):
        dx = float(mouse_events[i].get("x", 0.0)) - float(mouse_events[i - 1].get("x", 0.0))
        dy = float(mouse_events[i].get("y", 0.0)) - float(mouse_events[i - 1].get("y", 0.0))
        path_len += math.hypot(dx, dy)
    x0 = float(mouse_events[0].get("x", 0.0))
    y0 = float(mouse_events[0].get("y", 0.0))
    x1 = float(mouse_events[-1].get("x", 0.0))
    y1 = float(mouse_events[-1].get("y", 0.0))
    direct = math.hypot(x1 - x0, y1 - y0)
    straightness = (direct / path_len) if path_len > 1e-6 else 1.0
    return straightness, (x0, y0, x1, y1)


class ReplayDetector:
    """Detects replay of identical or slightly perturbed previous mouse trajectories."""

    def __init__(
        self,
        similarity_threshold: float = 0.94,
        max_history_size: int = 25,
        max_compare_window: int = 15,
        store: Optional[Any] = None,
    ):
        self.similarity_threshold = similarity_threshold
        self.max_history_size = max_history_size
        self.max_compare_window = max_compare_window
        self.session_cache: List[Dict[str, Any]] = []
        self._store: Optional[Any] = store

    def attach_store(self, store: Optional[Any]) -> None:
        """Attaches or detaches a shared multi-worker replay store backend."""
        self._store = store

    @property
    def backend_name(self) -> str:
        if self._store is not None:
            return str(getattr(self._store, "backend_name", "shared"))
        return "memory"

    def get_cache_count(self, scope: Optional[str] = None) -> int:
        if self._store is not None:
            try:
                return int(self._store.count(scope))
            except Exception:
                pass
        return len(self.session_cache)

    def register_session(
        self,
        session_id: str,
        mouse_events: List[Dict[str, Any]],
        scope: str = "global",
        db: Optional[Any] = None,
    ):
        """Stores pre-normalized trajectory and geometry metadata in local or shared store."""
        if not mouse_events or len(mouse_events) < 5:
            return

        straightness, endpoints = _trajectory_linearity_and_endpoints(mouse_events)
        entry = {
            "session_id": session_id,
            "scope": scope,
            "resampled": normalize_and_resample_trajectory(mouse_events, num_points=40),
            "aspect_ratio": compute_bounding_box_aspect(mouse_events),
            "event_count": len(mouse_events),
            "straightness": straightness,
            "endpoints": endpoints,
        }

        if self._store is not None:
            try:
                self._store.save_entry(scope, entry, self.max_history_size, db=db)
                return
            except Exception:
                pass

        self.session_cache = [
            s
            for s in self.session_cache
            if not (s["session_id"] == session_id and s.get("scope", "global") == scope)
        ]
        self.session_cache.append(entry)
        if len(self.session_cache) > self.max_history_size:
            self.session_cache.pop(0)

    def check_replay(
        self,
        current_session_id: str,
        current_mouse_events: List[Dict[str, Any]],
        scope: str = "global",
        db: Optional[Any] = None,
        exclude_session_ids: Optional[Any] = None,
    ) -> Tuple[float, Optional[str], bool]:
        """
        Compares current mouse trajectory with cached recent sessions.
        Pre-filters candidates by bounding-box aspect ratio and event count before DTW.
        Returns (max_similarity, matched_session_id, is_replay).

        exclude_session_ids: visits that must never count as a replay
        match — the prior page visits of the same journey. Classification
        is journey-cumulative, so a successor visit's trajectory contains
        its predecessors' events by construction; matching one is a
        self-match, not a replay attack (Gate 2 run008: empty final
        /dashboard visit matched its /rights predecessor at 100%).
        """
        if not current_mouse_events or len(current_mouse_events) < 5:
            return 0.0, None, False

        candidates: List[Dict[str, Any]]
        if self._store is not None:
            try:
                candidates = list(self._store.load_candidates(scope, self.max_compare_window, db=db))
            except Exception:
                candidates = [
                    s for s in self.session_cache if s.get("scope", "global") == scope
                ][-self.max_compare_window:]
        else:
            candidates = [
                s for s in self.session_cache if s.get("scope", "global") == scope
            ][-self.max_compare_window:]

        if not candidates:
            return 0.0, None, False

        curr_aspect = compute_bounding_box_aspect(current_mouse_events)
        curr_count = len(current_mouse_events)
        curr_straight, curr_pts = _trajectory_linearity_and_endpoints(current_mouse_events)
        curr_resampled = normalize_and_resample_trajectory(current_mouse_events, num_points=40)

        max_sim = 0.0
        matched_id = None

        # Cap sliding historical cache comparison window to most recent candidates
        excluded = set(exclude_session_ids or ())
        excluded.add(current_session_id)
        for item in reversed(candidates[-self.max_compare_window:]):
            if item["session_id"] in excluded:
                continue

            # Fast geometric pre-filter: skip DTW if bounding-box aspect or path length diverges sharply
            cached_aspect = item.get("aspect_ratio", 1.0)
            if abs(curr_aspect - cached_aspect) / max(curr_aspect, cached_aspect, 1e-6) > 0.35:
                continue
            cached_count = item.get("event_count", 0)
            if cached_count > 0 and (min(curr_count, cached_count) / max(curr_count, cached_count)) < 0.40:
                continue

            # Near-linear sweeps collapse identically under [0, 1] normalization; require
            # tight matching screen start/end geometry before calling distinct linear paths a replay.
            cached_straight = float(item.get("straightness", 0.0))
            if curr_straight > 0.94 and cached_straight > 0.94 and "endpoints" in item:
                ex0, ey0, ex1, ey1 = item["endpoints"]
                start_dist = math.hypot(curr_pts[0] - ex0, curr_pts[1] - ey0)
                end_dist = math.hypot(curr_pts[2] - ex1, curr_pts[3] - ey1)
                if (start_dist + end_dist) * 0.5 > 15.0:
                    continue

            sim = compute_resampled_similarity(curr_resampled, item["resampled"])
            if sim > max_sim:
                max_sim = sim
                matched_id = item["session_id"]
                if max_sim >= self.similarity_threshold:
                    break

        is_replay = max_sim >= self.similarity_threshold

        return round(max_sim, 4), matched_id if is_replay else None, is_replay
