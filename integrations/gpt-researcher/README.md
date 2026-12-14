# Using Pith + ni inside GPT Researcher

GPT Researcher supports remote MCP retrievers natively. Point `RETRIEVER=mcp` at Pith's zero-credential read-only MCP endpoint (`https://pith.science/mcp`) so every research report checks cited arXiv papers for conditions, Lean 4 formal statement differences, and later changes.

## Quick setup

```python
from gpt_researcher import GPTResearcher

researcher = GPTResearcher(
    query="Does Low and Chuang (arXiv:1610.06546) require A(x) = 1 or A(1) = 1 for qubitization?",
    report_type="research_report",
    mcp_configs=[
        {
            "name": "pith",
            "connection_url": "https://pith.science/mcp",
            "connection_type": "streamable_http",
            "tool_name": "check_claim_use",
        }
    ],
)
```

No signup, account, or API key is required. Save the returned `snapshot_receipt.cursor` with your report and call `reconsider_uses` later whenever you want to verify whether any cited evidence changed.
