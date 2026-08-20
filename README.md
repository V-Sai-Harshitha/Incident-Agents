# AI Incident Agents

A reusable Python package for automated incident detection, evidence analysis, root-cause analysis, and incident reporting.

The package is designed to work independently of a specific application or service. It can be integrated with different applications, microservices, monitoring systems, and Temporal deployments.

---

## Overview

AI Incident Agents provides a modular incident-analysis pipeline:

```text
                    Incident Event
                          |
                          v
                +-------------------+
                | Component Agent   |
                +-------------------+
                          |
                          v
                +-------------------+
                | Evidence Agent    |
                +-------------------+
                          |
                          v
                +-------------------+
                | Root Cause Agent  |
                +-------------------+
                          |
                          v
                +-------------------+
                | Incident Report   |
                +-------------------+
```

### How It Works

When an incident occurs, the incident workflow is triggered and the agents analyze it step by step.

For example, if `order-service` throws:

```text
TypeError: unsupported operand type(s) for +: 'int' and 'str'
```

the flow is:

```text
Incident Trigger
      |
      v
Component Agent
Identifies the affected service and incident type
      |
      v
Evidence Agent
Collects/analyzes logs and metrics from Loki/Prometheus
      |
      v
Root Cause Agent
Identifies why the error occurred and suggests actions
      |
      v
Incident Report
Generates the final report with error details,
root cause, impact, and recommended actions
```

In simple terms:

- **Component Agent** → *What service is affected?*
- **Evidence Agent** → *What evidence proves the incident?*
- **Root Cause Agent** → *Why did it happen?*
- **Incident Report** → *What happened and what should be done?*

For example, the final report can automatically identify:

```text
Error: TypeError
File: /app/app/services/order_service.py
Line: 53
Function: create_order
Code: result = data["quantity"] + "10"
Root Cause: Integer and string were used in an addition operation.
```

The error details are extracted automatically from the application's observability data; they are not hardcoded into the agents.