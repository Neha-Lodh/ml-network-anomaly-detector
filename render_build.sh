#!/usr/bin/env bash
# Render "Build Command":  bash render_build.sh
set -e
pip install -r requirements.txt
python scripts/download_geolite2.py        # optional: needs MAXMIND_ACCOUNT_ID + MAXMIND_LICENSE_KEY; never fails the build
python train_model.py                      # the models are not in git, so build them here
