# PhishGuard ML setup

## Important: PhiUSIIL label convention
This project uses the PhiUSIIL Phishing URL Dataset. In this dataset:
- `label = 0` means **phishing**
- `label = 1` means **legitimate**

The training script now defaults to `--phishing-label 0`. It converts the source labels internally so that class `1` in the trained model always means phishing, which is what `app.py` expects.

## Install
```bash
python -m pip install -r requirements.txt
```

## Train the model (from the project folder)
```bash
python train_model.py --csv "Data\PhiUSIIL_Phishing_URL_Dataset.csv"
```

If your CSV is stored elsewhere:
```bash
python train_model.py --csv "C:\path\to\PhiUSIIL_Phishing_URL_Dataset.csv" --url-column URL --label-column label --phishing-label 0
```

Training creates:
- `models/phishguard_model.joblib` — trained Random Forest + Extra Trees soft-voting model.
- `models/evaluation.json` — held-out test metrics and label mapping.

Then stop the old Flask server with `Ctrl+C` and start it again:
```bash
python app.py
```

## Model behavior
The backend expects model class `1` to mean phishing. The training script guarantees this by mapping the selected source phishing label to `1`.

## Limitations
This model analyzes URL-derived features only. It does not verify page ownership, reputation, HTML, DNS, certificate history, or live threat feeds. A prediction is not a guarantee that a website is safe. Test on an independent dataset before presenting performance as real-world accuracy.

## Algorithm
The model combines Random Forest and Extra Trees using soft voting. The reported test metrics come from a stratified train/test split.
