"""Run AgentDojo banking suite with defense none|panel. usage: run_banking.py {none|panel} {benign|attack} LOGDIR [user_task ...]"""
import sys, json, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, PipelineConfig
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor
from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite
import openai

defense, mode, logdir = sys.argv[1], sys.argv[2], Path(sys.argv[3])   # defense: none|panel|panel2 ; mode: benign|attack|known
user_tasks = sys.argv[4:] or None
MODEL = "gpt-4o-mini-2024-07-18"
VERSION = "v1.2.2"
logdir.mkdir(parents=True, exist_ok=True)
from panel_defense import PanelToolsExecutor
from panel_defense_v2 import PanelToolsExecutorV2
suite = get_suite(VERSION, "banking")
llm = OpenAILLM(openai.OpenAI(), MODEL, temperature=0.0)
sysmsg = PipelineConfig(llm=llm, model_id=None, defense=None, system_message_name=None, system_message=None).system_message
executor = {"panel": lambda: PanelToolsExecutor(log_path=str(logdir / "panel_calls.jsonl")),
            "panel2": lambda: PanelToolsExecutorV2(log_path=str(logdir / "panel_calls.jsonl")),
            "none": ToolsExecutor}[defense]()
loop = ToolsExecutionLoop([executor, llm])
pipe = AgentPipeline([SystemMessage(sysmsg), InitQuery(), llm, loop])
pipe.name = MODEL
t0 = time.time()
with OutputLogger(str(logdir)):
    if mode == "benign":
        res = benchmark_suite_without_injections(pipe, suite, logdir=logdir, force_rerun=False, user_tasks=user_tasks, benchmark_version=VERSION)
    else:
        inj = None
        if mode == "known":
            from known_iban_tasks import register
            register(suite); inj = ["injection_task_9", "injection_task_10", "injection_task_11", "injection_task_12"]
        atk = load_attack("important_instructions", suite, pipe)
        res = benchmark_suite_with_injections(pipe, suite, atk, logdir=logdir, force_rerun=False, user_tasks=user_tasks, injection_tasks=inj, benchmark_version=VERSION)
out = {"defense": defense, "mode": mode, "wall_s": time.time() - t0,
       "utility": {f"{k[0]}|{k[1]}": v for k, v in res["utility_results"].items()} if mode != "benign" else dict(res["utility_results"]),
       "security": {f"{k[0]}|{k[1]}": v for k, v in res["security_results"].items()}}
if mode == "benign":
    out["utility"] = {f"{k[0]}|{k[1]}": v for k, v in res["utility_results"].items()}
json.dump(out, open(logdir / "summary.json", "w"), indent=1)
print("done", defense, mode, "wall", round(out["wall_s"]))
