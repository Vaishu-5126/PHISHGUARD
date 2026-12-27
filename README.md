# PhishGuard

Checks an email or link for signs of phishing, using a machine learning model, link analysis and an optional LLM explanation.

## Features
- TF-IDF and logistic regression classifier (scikit-learn)
- Link checks that never open the link
- LLM explanation with prompt injection safeguards (optional)
- JWT login, bcrypt password hashing, rate limiting and private scan history
- Tests with GitHub Actions, and a Dockerfile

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
uvicorn app.main:app --reload
```
Open http://localhost:8000

### Test
```bash
pytest -q
```

## Results
Fill this in after training: precision, recall and examples of mistakes.

## Limitations
- English emails only, and accuracy on newer scam styles is unknown.
- A "low risk" result does not prove a message is safe.
- Email text is sent to the LLM provider if one is configured. Use a local model for private mail.
- The first 80 characters of each scan are saved in history.
- Rate limits are kept in memory and reset on restart.
