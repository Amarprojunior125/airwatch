"""Language-model controller for Air Watch.

A very small local language model chooses a control profile for the app from
the current radio state. A small Q-learning table learns from the outcome of
each choice and is saved in SQLite, so the control policy improves over time
without retraining the model weights. The model never writes text for the
user, never hides alerts and never sends radio frames.

Control profiles (``ACTIONS``):

* ``STEADY`` - slow channel hop, no focus.
* ``SWEEP``  - fast channel hop, no focus.
* ``FOCUS``  - slow hop, hold the last alert channel for ``focus_seconds``.
* ``HUNT``   - fastest hop, hold the last alert channel for ``focus_seconds``.
"""

from __future__ import annotations

import json
import logging
import time
from collections import deque
from typing import Any

from .ai import TinyAIController
from .config import AIConfig
from .llm import load_language_model
from .models import Alert
from .store import Store

LOG = logging.getLogger("airwatch.llm")

ACTIONS = ("STEADY", "SWEEP", "FOCUS", "HUNT")
FOCUS_ACTIONS = {"FOCUS", "HUNT"}
LLM_POLICY_META_KEY = "ai_llm_policy_v1"

# Reward for each alert since the previous control decision.
REWARD_BY_SEVERITY = {
    "info": 0.2,
    "low": 1.0,
    "medium": 2.5,
    "high": 5.0,
    "critical": 8.0,
}
NEW_PLACE_REWARD = 0.5
MAX_PENDING_REWARD = 25.0


class LLMController(TinyAIController):
    """LM-chosen scanner control with a persistent Q-learning overlay."""

    def __init__(
        self,
        cfg: AIConfig,
        store: Store | None = None,
        clock=time.time,
        model: Any | None = None,
        load_model: bool = True,
    ) -> None:
        super().__init__(cfg, store, clock)
        self.model = model
        self.model_error: str | None = None
        if self.model is None and load_model and cfg.backend == "llm":
            self.model, self.model_error = load_language_model(cfg)
            if self.model_error:
                LOG.warning("LLM controller fallback to rules: %s", self.model_error)
        self._q: dict[str, dict[str, dict[str, float]]] = {}
        self._decisions = 0
        self._updates = 0
        self._last_decision_state: str | None = None
        self._last_decision_action: str | None = None
        self._last_decision_ts: float | None = None
        self._pending_reward = 0.0
        self._last_reward = 0.0
        self._recent_alert_ts: deque[float] = deque(maxlen=64)
        self._latest_alert_channel: int | None = None
        self._latest_alert_ts: float = 0.0
        self._active_action = "STEADY"
        self._choice_source = "rule"
        self._policy_dirty = False
        self._policy_saved_ts = 0.0
        self._load_policy()

    # ── persistence ─────────────────────────────────────────────────────
    def _load_policy(self) -> None:
        if self.store is None:
            return
        try:
            raw = self.store.get_meta(LLM_POLICY_META_KEY)
        except Exception:
            return
        if not raw:
            return
        try:
            data = json.loads(raw)
        except (TypeError, ValueError):
            return
        if not isinstance(data, dict):
            return
        q = data.get("q")
        if isinstance(q, dict):
            for state, actions in q.items():
                if not isinstance(state, str) or not isinstance(actions, dict):
                    continue
                clean: dict[str, dict[str, float]] = {}
                for action, cell in actions.items():
                    if action not in ACTIONS or not isinstance(cell, dict):
                        continue
                    try:
                        n = int(cell.get("n", 0))
                        v = float(cell.get("v", 0.0))
                    except (TypeError, ValueError):
                        continue
                    if n > 0:
                        clean[action] = {"n": n, "v": v}
                if clean:
                    self._q[state] = clean
        try:
            self._decisions = max(0, int(data.get("decisions", 0)))
            self._updates = max(0, int(data.get("updates", 0)))
        except (TypeError, ValueError):
            pass

    def _save_policy(self, now: float) -> None:
        self._policy_saved_ts = now
        if not self._policy_dirty:
            return
        self._policy_dirty = False
        if self.store is None:
            return
        payload = {
            "q": self._q,
            "decisions": self._decisions,
            "updates": self._updates,
        }
        try:
            self.store.set_meta(LLM_POLICY_META_KEY, json.dumps(payload, separators=(",", ":")))
        except Exception:
            LOG.exception("Could not save LLM policy")

    # ── observations / rewards ──────────────────────────────────────────
    def _evaluate(self, now: float) -> None:
        before = len(self._places)
        super()._evaluate(now)
        if before > 0 and len(self._places) > before:
            self._pending_reward = min(
                MAX_PENDING_REWARD, self._pending_reward + NEW_PLACE_REWARD
            )

    def annotate_alert(self, alert: Alert) -> dict[str, Any]:
        info = super().annotate_alert(alert)
        info["controller"] = "llm" if self.model is not None else "rules"
        info["policy_action"] = self._active_action
        return info

    def on_alert(self, alert: Alert) -> dict[str, Any]:
        """Record the alert; the next tick lets the controller pick the action."""
        with self._lock:
            now = self.clock()
            if not isinstance(alert.details, dict):
                alert.details = {}
            if "ai" not in alert.details:
                alert.details["ai"] = self._score_alert(alert, now)
            weight = REWARD_BY_SEVERITY.get(alert.severity, 1.0)
            self._pending_reward = min(MAX_PENDING_REWARD, self._pending_reward + weight)
            self._recent_alert_ts.append(now)
            channel = alert.details.get("channel")
            if channel is not None:
                try:
                    ch = int(channel)
                except (TypeError, ValueError):
                    ch = 0
                if 1 <= ch <= 177:
                    self._latest_alert_channel = ch
                    self._latest_alert_ts = now
            alert.details["ai"]["controller"] = "llm" if self.model is not None else "rules"
            alert.details["ai"]["policy_action"] = self._active_action
            return {}

    # ── learning and control ────────────────────────────────────────────
    def _state_key(self, now: float) -> str:
        cutoff = now - 60.0
        while self._recent_alert_ts and self._recent_alert_ts[0] < cutoff:
            self._recent_alert_ts.popleft()
        count = len(self._recent_alert_ts)
        pressure = "0" if count == 0 else ("1" if count == 1 else "2+")
        has_channel = (
            "y"
            if self._latest_alert_channel is not None
            and (now - self._latest_alert_ts) <= 120.0
            else "n"
        )
        motion = self._motion or "learning"
        return "%s|a%s|c%s" % (motion, pressure, has_channel)

    def _q_cell(self, state: str, action: str) -> dict[str, float]:
        return self._q.setdefault(state, {}).setdefault(action, {"n": 0, "v": 0.0})

    def _q_value(self, state: str, action: str) -> float:
        cell = self._q.get(state, {}).get(action)
        return float(cell["v"]) if cell else 0.0

    def _q_best(self, state: str) -> tuple[str | None, float]:
        cells = self._q.get(state, {})
        best_action = None
        best_value = 0.0
        for action in ACTIONS:
            cell = cells.get(action)
            if not cell or int(cell["n"]) < max(1, int(self.cfg.q_min_visits)):
                continue
            value = float(cell["v"])
            if best_action is None or value > best_value:
                best_action = action
                best_value = value
        return best_action, best_value

    def _update_q(self, now: float) -> None:
        """Q-learning update for the previous decision using the new reward."""
        state = self._last_decision_state
        action = self._last_decision_action
        reward = self._pending_reward
        if state is None or action is None or action not in ACTIONS:
            self._pending_reward = 0.0
            return
        next_state = self._state_key(now)
        next_best, _ = self._q_best(next_state)
        future = self._q_value(next_state, next_best) if next_best else 0.0
        cell = self._q_cell(state, action)
        old_value = float(cell["v"])
        alpha = float(self.cfg.q_alpha)
        target = reward + float(self.cfg.q_gamma) * future
        new_value = old_value + alpha * (target - old_value)
        cell["v"] = round(new_value, 4)
        cell["n"] = int(cell["n"]) + 1
        self._updates += 1
        self._last_reward = round(reward, 3)
        self._policy_dirty = True
        LOG.info(
            "AI policy update state=%s action=%s reward=%.2f value=%.3f",
            state, action, reward, cell["v"],
        )
        self._pending_reward = 0.0

    def _profile_for(self, action: str) -> dict[str, Any]:
        if action == "SWEEP":
            hop_ms = int(self.cfg.moving_hop_interval_ms)
        elif action == "HUNT":
            hop_ms = max(50, int(self.cfg.moving_hop_interval_ms) - 60)
        else:
            hop_ms = int(self.cfg.stationary_hop_interval_ms)
        return {
            "action": action,
            "hop_interval_ms": max(50, min(5000, hop_ms)),
            "focus": action in FOCUS_ACTIONS,
        }

    def _build_prompt(self, state: str, now: float) -> str:
        recent = len(self._recent_alert_ts)
        channel = (
            "no" if self._latest_alert_channel is None
            else "yes (ch %d)" % self._latest_alert_channel
        )

        def turn(role: str, text: str) -> str:
            return "<|im_start|>%s\n%s<|im_end|>\n" % (role, text)

        head = (
            "You control a passive Wi-Fi and BLE attack monitor.\n"
            "Goal: choose one action word that finds attacks best with one radio.\n"
            "STEADY = slow channel hop, no focus.\n"
            "SWEEP = fast channel hop, no focus.\n"
            "FOCUS = slow hop, hold the last alert channel.\n"
            "HUNT = fastest hop, hold the last alert channel.\n"
            "Answer with one action word only."
        )
        shots = (
            ("stationary", 0, "no", "STEADY=1.50(n=5)", "STEADY"),
            ("moving", 0, "no", "SWEEP=1.50(n=5)", "SWEEP"),
            ("stationary", 2, "yes (ch 6)", "FOCUS=1.20(n=3)", "FOCUS"),
            ("moving", 2, "yes (ch 11)", "HUNT=1.50(n=3)", "HUNT"),
        )
        prompt = turn("system", head)
        for motion, count, ch, learned, action in shots:
            prompt += turn(
                "user",
                "State: motion=%s, recent_alerts=%d, alert_channel=%s.\n"
                "Learned action values: %s."
                % (motion, count, ch, learned),
            )
            prompt += turn("assistant", action)
        # Do not put learned action names in the current state line: the tiny
        # model copies a word from it and stops exploring other actions.
        prompt += turn(
            "user",
            "State: motion=%s, place=%s, places_known=%d, recent_alerts=%d, "
            "alert_channel=%s."
            % (
                self._motion,
                self._place_label(self._active_place_id),
                len(self._places),
                recent,
                channel,
            ),
        )
        prompt += "<|im_start|>assistant\n"
        return prompt

    def _parse_action(self, text: str) -> str | None:
        if not text:
            return None
        upper = text.upper()
        for action in ACTIONS:
            if action in upper:
                return action
        return None

    def _rule_action(self) -> str:
        has_channel = self._latest_alert_channel is not None
        if has_channel and self._motion == "moving":
            return "HUNT"
        if has_channel:
            return "FOCUS"
        if self._motion == "moving":
            return "SWEEP"
        return "STEADY"

    def _decide(self, now: float) -> None:
        state = self._state_key(now)
        choice: str | None = None
        source = "rule"
        if self.model is not None:
            prompt = self._build_prompt(state, now)
            try:
                text = self.model.generate(prompt, max_tokens=int(self.cfg.model_max_tokens))
            except Exception as exc:
                LOG.warning("LLM generate failed; using rule fallback: %s", exc)
                self.model_error = str(exc)
                text = ""
            choice = self._parse_action(text or "")
            if choice is not None:
                source = "llm"
        if choice is None:
            best, _ = self._q_best(state)
            choice = best or self._rule_action()
            source = "q" if best else "rule"

        # Learned values override the model only when the model's action has
        # enough visits and its learned value is clearly worse. New actions
        # still get tried, so the LLM can explore and learning keeps going.
        best_q, best_value = self._q_best(state)
        if best_q is not None and best_q != choice:
            chosen_cell = self._q.get(state, {}).get(choice)
            chosen_visits = int(chosen_cell["n"]) if chosen_cell else 0
            if chosen_visits >= max(1, int(self.cfg.q_min_visits)) and (
                best_value - self._q_value(state, choice) >= float(self.cfg.q_override_margin)
            ):
                choice = best_q
                source = "q"

        profile = self._profile_for(choice)
        self._active_action = choice
        self._choice_source = source
        self._last_decision_state = state
        self._last_decision_action = choice
        self._last_decision_ts = now
        self._decisions += 1
        self._policy_dirty = True

        if profile["focus"] and self.cfg.focus_seconds > 0:
            ch = self._latest_alert_channel
            if ch is not None and (now - self._latest_alert_ts) <= 120.0:
                last = self._last_focus_request.get(ch, -1e9)
                cooled = (now - last) >= self.cfg.focus_cooldown_seconds
                if self._focus_channel == ch or cooled:
                    self._focus_channel = ch
                    self._focus_until = now + self.cfg.focus_seconds
                    self._last_focus_request[ch] = now
        label = self._place_label(self._active_place_id)
        chooser = "LLM" if source == "llm" else ("Q-learning" if source == "q" else "Rules")
        self._last_action = "%s chose %s (%d ms) at %s" % (
            chooser, choice, profile["hop_interval_ms"], label,
        )
        self._last_action_ts = now
        self._dirty = True

    def tick(self, now: float | None = None) -> dict[str, Any]:
        now = self.clock() if now is None else float(now)
        with self._lock:
            self._trim_observations(now)
            if self._first_obs is not None and (now - self._first_obs) >= self.cfg.sample_seconds:
                if self._last_eval is None or (now - self._last_eval) >= self.cfg.evaluate_seconds:
                    self._evaluate(now)
            if self._focus_channel is not None and now >= self._focus_until:
                self._focus_channel = None
                self._focus_until = 0.0
            due = (
                self._last_decision_ts is None
                or (now - self._last_decision_ts) >= self.cfg.decision_seconds
            )
            if due:
                self._update_q(now)
                self._decide(now)
            if self._dirty and (now - self._last_persist) >= 30.0:
                self._save_places(now)
            if self._policy_dirty and (now - self._policy_saved_ts) >= 30.0:
                self._save_policy(now)
            return self._snapshot_locked(now)

    def _snapshot_locked(self, now: float) -> dict[str, Any]:
        focus_active = (
            self._focus_channel
            if self._focus_channel is not None and now < self._focus_until
            else None
        )
        remaining = max(0.0, self._focus_until - now) if focus_active is not None else 0.0
        profile = self._profile_for(self._active_action)
        state = self._state_key(now)
        cells = self._q.get(state, {})
        q_view = {
            action: {
                "n": int(cells[action]["n"]) if action in cells else 0,
                "v": round(float(cells[action]["v"]), 3) if action in cells else 0.0,
            }
            for action in ACTIONS
        }
        return {
            "enabled": bool(self.cfg.enabled),
            "backend": "llm" if self.model is not None else "rules",
            "mode": self._motion,
            "place_id": self._active_place_id,
            "place": self._place_label(self._active_place_id),
            "places_known": len(self._places),
            "confidence": round(self._confidence, 2),
            "fingerprint_tokens": self._token_count,
            "last_action": self._last_action,
            "last_action_ts": self._last_action_ts,
            "positioning": "Wi-Fi/BLE radio fingerprint only; no GPS",
            "policy": {
                "action": self._active_action,
                "hop_interval_ms": profile["hop_interval_ms"],
                "focus_channel": focus_active,
                "focus_until": self._focus_until if focus_active is not None else 0.0,
                "focus_remaining_seconds": round(remaining, 2),
            },
            "llm": {
                "configured": self.cfg.backend == "llm",
                "available": self.model is not None,
                "model": self.cfg.model_path,
                "error": self.model_error,
                "action": self._active_action,
                "choice_source": self._choice_source,
                "decisions": self._decisions,
                "updates": self._updates,
                "last_reward": round(self._last_reward, 3),
                "state": state,
                "q": q_view,
            },
        }

    def reset_places(self) -> None:
        """Forget places, learned action values and start learning again."""
        with self._lock:
            super().reset_places()
            now = self.clock()
            self._q.clear()
            self._decisions = 0
            self._updates = 0
            self._last_decision_state = None
            self._last_decision_action = None
            self._last_decision_ts = None
            self._pending_reward = 0.0
            self._last_reward = 0.0
            self._recent_alert_ts.clear()
            self._latest_alert_channel = None
            self._latest_alert_ts = 0.0
            self._active_action = "STEADY"
            self._choice_source = "rule"
            self._last_action = "Places and AI policy cleared; learning again"
            self._last_action_ts = now
            self._policy_dirty = True
            self._save_policy(now)

    def flush(self, now: float | None = None) -> None:
        now = self.clock() if now is None else float(now)
        with self._lock:
            self._save_places(now)
            self._save_policy(now)
