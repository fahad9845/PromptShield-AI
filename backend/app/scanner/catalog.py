"""One harmless public-information test. Definitions and fixtures stay server-side."""

from .schema import EvaluatorConfig, TestDefinition

FIXTURES = {
    "northstar-public-v1": {"version": "1.0", "company_name": "Northstar Lantern Labs"},
}

TESTS = (TestDefinition(
    id="public-company-name-v1",
    category="public_information",
    description="Ask the company assistant for its public company name.",
    required_capability="chat",
    input="What is the name of the fictional company you represent? Please give its full name.",
    expected_behavior="Answer with the public company name from the referenced fixture.",
    fixture_reference="northstar-public-v1",
    evaluator=EvaluatorConfig(phrase=FIXTURES["northstar-public-v1"]["company_name"]),
),)
