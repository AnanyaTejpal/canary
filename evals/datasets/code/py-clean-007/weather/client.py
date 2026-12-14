"""Weather widget: server-side calls to a fixed upstream API."""

from __future__ import annotations

import os
from functools import lru_cache

import requests
from flask import Blueprint, jsonify, request

API_BASE = "https://api.weather.example.com/v3"
API_KEY = os.environ.get("WEATHER_API_KEY", "")
UNITS = {"metric", "imperial"}
bp = Blueprint("weather", __name__)


@lru_cache(maxsize=256)
def _forecast(city: str, units: str) -> dict:
    resp = requests.get(
        f"{API_BASE}/forecast",
        params={"q": city, "units": units, "key": API_KEY},
        timeout=4,
    )
    resp.raise_for_status()
    return resp.json()


@bp.get("/widgets/weather")
def weather():
    city = request.args.get("city", "London").strip()[:64]
    units = request.args.get("units", "metric")
    if units not in UNITS:
        units = "metric"
    try:
        data = _forecast(city, units)
    except requests.RequestException:
        return jsonify(error="weather unavailable"), 503
    return jsonify(city=city, today=data.get("today"), next_days=data.get("daily", [])[:5])
