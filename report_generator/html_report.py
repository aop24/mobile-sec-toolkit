"""
Renders an AnalysisReport into an HTML file using Jinja2.
"""

import os
from jinja2 import Environment, FileSystemLoader

TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "templates")


def render_html(report, output_path: str) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATE_DIR), autoescape=True)
    template = env.get_template("report.html.j2")

    html = template.render(
        report=report,
        severity_counts={k.value: v for k, v in report.findings_by_severity.items()},
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    return output_path
