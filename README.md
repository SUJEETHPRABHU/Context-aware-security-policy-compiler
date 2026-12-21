# Context-Aware Security Policy Compiler — HTML/CSS/JS + FastAPI
This web app uses a standalone HTML/CSS/vanilla JavaScript frontend and FastAPI backend adapter over the attached Python source's security engine.

## Run
1. Python 3.10+
2. `pip install -r requirements.txt`
3. `uvicorn server:app --host 127.0.0.1 --port 8000`
4. Open http://127.0.0.1:8000

For AI compilation, install/start Ollama and pull `qwen3:8b`. Template compiler can run offline.

Research caveats: local in-process state, single-user demo, simulated enforcement, external context not independently attested, counterfactual output is analysis not formal proof. Backend alone evaluates authorization. Verify in your environment before demo/publishing.
