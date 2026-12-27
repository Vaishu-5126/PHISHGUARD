# PhishGuard

Checks an email or link for signs of phishing, using a machine learning model and link analysis.

## Features
- TF-IDF and logistic regression classifier (scikit-learn)
- Link checks that never open the link
- JWT login, bcrypt password hashing, rate limiting and private scan history
- Automated tests with GitHub Actions

## Setup (Git Bash on Windows)
```bash
python -m venv .venv
source .venv/Scripts/activate      # Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt
```

### Data and training
Download `Phishing_Email.csv` from
https://huggingface.co/datasets/zefang-liu/phishing-email-dataset
(a copy of the Kaggle "Phishing Email Detection" data, listed as LGPL-3.0) into `data/`.
```bash
python train.py data/Phishing_Email.csv
```

### Run
```bash
cp .env.example .env               # set JWT_SECRET
python -m uvicorn app.main:app --reload
```
Open