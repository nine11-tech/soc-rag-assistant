# UI labels (FR / EN)

Every text shown by the Streamlit UI comes from these two files:

- `fr.json` — French labels
- `en.json` — English labels

## How labels work

Each file is a flat JSON object `{"key": "text"}`. The page loads one file
with `helpers.load_labels("fr")` or `helpers.load_labels("en")` and shows a
label with `L["key"]`. The UI shows one language at a time, so no text is
ever written directly in `app.py`.

## Rule: same keys in both files

`fr.json` and `en.json` must always have exactly the same keys. The tests
check this (`tests/test_ui_helpers.py`), and they also check that a page in
one language never shows a label of the other (`tests/test_ui_language.py`).

## How to add a label

1. Add the key with its French text to `fr.json`.
2. Add the same key with its English text to `en.json`.
3. Use it in the page: `st.text(L["my_new_key"])`.
4. Run `pytest` — it fails if a key is missing in one of the files.
