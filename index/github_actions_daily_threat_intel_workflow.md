name: Update Daily Threat Intel

on:
  # Runs automatically every day at 00:00 UTC (05:30 AM IST)
  schedule:
    - cron: '0 0 * * *'
  # Allows you to run it manually anytime from the Actions tab
  workflow_dispatch:

permissions:
  contents: write

jobs:
  fetch-intel:
    runs-on: ubuntu-latest

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Install dependencies
        run: pip install feedparser requests

      - name: Run Threat Intel Aggregator
        run: python fetch_intel.py

      - name: Commit and push updated data.json
        run: |
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          git add data.json
          git diff --staged --quiet || git commit -m "chore: update daily threat intel feed"
          git push