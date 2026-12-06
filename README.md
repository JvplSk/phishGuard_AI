# PhishGuard
Flask-based prototype for URL-only phishing risk analysis.

## Run
```bash
python -m pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

## Train the PhiUSIIL model
The included dataset is in `Data/PhiUSIIL_Phishing_URL_Dataset.csv`.
For PhiUSIIL, `label=0` is phishing and `label=1` is legitimate. Train with:
```bash
python train_model.py --csv "Data\PhiUSIIL_Phishing_URL_Dataset.csv"
```
The script saves the model under `models/`. Restart Flask after training.
