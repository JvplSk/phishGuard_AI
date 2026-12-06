PhishGuard XDR Dashboard UI
===========================

The frontend has been redesigned to match the supplied dark SOC/XDR dashboard reference:
- Dark navy interface with magenta/red threat accents
- Threat score ring connected to the actual URL scan result
- Global threat landscape illustration (not a live threat feed)
- Recent scan activity, threat-signal visualization, detection-engine status
- Zero-trust checklist and URL risk indicator categories
- Responsive layout for desktop and mobile
- Existing Flask /scan API, trained model, feature extraction and fallback logic retained

Run on Windows:
1. Extract this ZIP.
2. Open the phishing_detector folder.
3. Open CMD in this folder.
4. Run: python -m pip install -r requirements.txt
5. Run: python app.py
6. Open http://127.0.0.1:5000

The dashboard's map and trend graphics are illustrative UI elements; they do not claim to show live global attacks or live network traffic. Actual phishing assessment appears after submitting a URL in the scanner.
