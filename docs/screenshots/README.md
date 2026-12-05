# NetWatch product screenshots

The README showcases real Chromium browser screenshots captured at a 1600 × 1050 viewport with full-page capture enabled. The application renders its actual HTML, CSS and JavaScript against isolated synthetic API responses. These are not generated illustrations, production measurements, or live network scans.

| Image | Workspace |
| --- | --- |
| [overview.png](overview.png) | Network posture, activity and change evidence |
| [port-audit.png](port-audit.png) | Authorized service exposure review |
| [risk-advisor.png](risk-advisor.png) | Local risk assessment and optional intelligence |

## Reproduce

From the repository root, in an isolated Python environment:

```sh
python -m pip install playwright==1.51.0
python -m playwright install chromium
python .github/scripts/capture_readme_screenshots.py.txt
```

The capture harness serves the frontend on loopback, intercepts API requests using synthetic fixtures, and checks the expected UI state before taking screenshots. It does not run network scans or use real credentials.

The browser screenshot workflow also records the PNGs as an Actions artifact. The older SVG files are retained as historical illustrative previews, not used in the current README.

Never commit screenshots containing real customer, employer, school, or home-network information.
