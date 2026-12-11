# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Students and developers evaluating Python AI agent projects, including academic reviewers demonstrating a repeatable static audit.

## Product Purpose

HalluciNot accepts a Python project as a ZIP upload or public GitHub URL and runs local static source analysis. Success means a user can import a project, start a scan, review evidence and remediation, and download a clear report without provider credentials or a running agent.

## Positioning

The analyzer combines general Python checks with deterministic agent-specific risk rules and explains uncertainty: findings are patterns, potential risks, missing checks, or manual-review recommendations, never proof of runtime security or exploitability.

## Operating Context

The web application is a beginner-friendly academic MVP. Project import, scans, findings, history, and PDF reports use backend data. Source projects are untrusted and are never executed.

## Capabilities and Constraints

Python only. Optional framework recognition includes LangGraph, CrewAI, AutoGen, and custom agents; framework recognition is not required. Analysis categories are code quality, security, prompt injection risks, agent architecture and tool safety, and evaluation/testing coverage. No external model/API keys are needed. ZIP and public GitHub URL are the supported inputs.

## Brand Commitments

The product name is HalluciNot. The initial dashboard direction is quiet and precise, with project import as its primary action.

## Evidence on Hand

No customer, benchmark, deployment, or runtime-security evidence is established. The interface must not fabricate scan counts or findings.

## Product Principles

- Explain what was observed and what remains uncertain.
- Never execute submitted source code.
- Automate the standard workflow and disclose skipped checks.
- Use persisted backend data for every result shown.
