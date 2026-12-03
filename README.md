# image-security-dashboard

GitHub Pages vulnerability dashboard for Conduktor product images.

Live: https://conduktor.github.io/image-security-dashboard

## What it shows

CVE status (Trivy + Grype) for the latest release and up to two LTS releases of:

- `conduktor/conduktor-gateway`
- `conduktor/conduktor-console` + `conduktor/conduktor-console-cortex`
- `conduktor/conduktor-schema-registry-proxy`

## How scans work

Three workflows run at 03:00, 12:00 and 18:00 UTC daily. Each reads
`https://cdn-conduktor-io.s3.eu-west-1.amazonaws.com/catalog/catalog.json`
to discover which versions to scan, runs Trivy and Grype against each Docker Hub
tag, and publishes results to the `badges` branch as `data/{image}/{version}.json`.

## Trigger a manual scan

Go to Actions → choose the workflow for the image → Run workflow.
Optionally enter a specific version; leave blank to scan all current versions.

## GH Pages setup

Served from `main` branch, `/docs` folder.
Configure via: Settings → Pages → Source: Deploy from branch → `main` / `docs/`.
