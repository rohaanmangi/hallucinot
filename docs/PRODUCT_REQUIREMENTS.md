# Product Requirements

## Vision
HalluciNot makes static security and quality findings in Python AI-agent projects understandable and actionable for developers, students, and academic reviewers.

## Problem
Security tools return specialized, fragmented output. Users need to know what was checked, which saved issues matter first, where they occur, and what practical step to take.

## User journey
1. Import a public GitHub repository.
2. Start an analysis and follow its persisted status.
3. Review actual totals, coverage, categories, and prioritized findings.
4. Expand an issue for impact, remediation, location, and technical evidence.
5. Download the scan PDF.
6. Optionally ask a scan-specific reviewer question and continue on its thread.

## Core features
- Static scans of Python AI-agent and ordinary Python projects, without running submitted code.
- Conventional security, prompt injection, agent tool safety, privacy, code quality, and evaluation/testing checks.
- Persisted project, scan, finding, and coverage views with real filters, pagination, and PDF reports.
- Plain-language issue explanations and optional model-backed review of stored findings.
- Three specialist roles: Security Analysis, AI Agent Risk, and Code Quality and Evaluation, conditionally routed by a Supervisor.

## Scope
Public GitHub input; optional LangGraph, CrewAI, and AutoGen recognition; custom Python agents and non-agent Python projects remain supported. Stored categories remain code_quality, security, prompt_injection, agent_safety, and evaluation_testing. The UI may group the two AI categories while retaining individual records.

## Out of scope
Private-repository credentials, target-code execution/install/testing, runtime penetration testing, LLM-created vulnerabilities, multiple language support, security scores, and unrelated orchestration.

## Limitations and success
Rules can miss context or flag safe patterns. Coverage is not assurance; redaction is pattern-based; model explanations can be incomplete. Account/session and ownership code exists in the current local implementation; production deployment and browser acceptance are not verified. Success means an authenticated user can import, scan, understand, filter, inspect, report, and optionally discuss a real scan without fabricated data or activity.
