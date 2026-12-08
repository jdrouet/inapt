---
status: accepted
---

# GitHub Releases are the only package source

## Context

inapt exists so a project can publish APT and APK repositories using only its GitHub Releases, with no package storage to run and no upload step.

## Decision

GitHub Releases are the only package source.

## Considered Options

A second source (uploads, S3, another registry) is out of scope.

## Consequences

Adding another source needs a new ADR that replaces this one.
