# Testing

Run:

```text
python -m pytest -q
python -m compileall -q src app.py scripts tests
python -m streamlit run app.py
```

The packaged tests cover normalization/pipeline behavior, detection, graph correlation, chain reconstruction, risk/alerts and model compatibility.
