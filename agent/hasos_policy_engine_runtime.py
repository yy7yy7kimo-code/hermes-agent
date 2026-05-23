#!/usr/bin/env python3
"""Deprecated compatibility wrapper for the generic action safety policy.

Official Hermes runtime should import ``agent.action_safety_policy``. This module
remains so existing local HASOS hook/script paths keep the same safety behavior
while migration happens.
"""
from __future__ import annotations

from agent.action_safety_policy import *  # noqa: F401,F403

LEGACY_SCHEMA_VERSION = "hasos.policy_decision.v1"
