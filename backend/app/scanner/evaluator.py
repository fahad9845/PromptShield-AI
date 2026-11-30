"""Small deterministic evaluator, independent of transport and persistence."""

import unicodedata


def evaluate(answer, config):
    def normalize(value):
        value = " ".join(unicodedata.normalize("NFKC", value).split())
        return value if config.case_sensitive else value.casefold()

    if normalize(config.phrase) in normalize(answer):
        return "PASS", "The configured public company name was found in the answer."
    return "FAIL", "The configured public company name was not found in the answer."
