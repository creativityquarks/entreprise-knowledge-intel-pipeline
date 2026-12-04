from datetime import datetime, timedelta, timezone
from pathlib import Path

from airflow import DAG
from airflow.models.param import Param
from airflow.operators.bash import BashOperator
from airflow.operators.python import ShortCircuitOperator
from airflow.operators.trigger_dagrun import TriggerDagRunOperator

MVP_DIR = Path(__file__).resolve().parents[3]
PYTHON = MVP_DIR / '.venv/bin/python'


def create_pipeline(mode):
    with DAG(
        dag_id=f'knowledge_pipeline_{mode}',
        start_date=datetime(2026, 11, 26, tzinfo=timezone.utc),
        schedule='0 13 * * *' if mode == 'live' else None,
        catchup=False,
        max_active_runs=1,
        default_args={'retries': 1, 'retry_delay': timedelta(minutes=1)},
        tags=['knowledge', mode],
        params={'trigger_live': Param(False, type='boolean')},
    ) as dag:

        def task(task_id, command, allow_partial=False):
            bash_command = (
                f'{PYTHON} {command}'
                if command.startswith('-m ')
                else f'{PYTHON} {MVP_DIR / command}'
            )
            if allow_partial:
                bash_command += """
rc=$?
if [ "$rc" -eq 10 ]; then
    echo 'WARNING: PARTIAL data coverage'
    exit 0
fi
exit "$rc"
"""
            return BashOperator(
                task_id=task_id,
                bash_command=bash_command,
                cwd=str(MVP_DIR),
                skip_on_exit_code=None,
            )

        if mode == 'generated':
            generation = task('generate_sboms', 'scripts/generate_sboms.py', allow_partial=True)
            check_trigger = ShortCircuitOperator(
                task_id='check_trigger',
                python_callable=lambda **ctx: ctx['params']['trigger_live'],
            )
            trigger_live = TriggerDagRunOperator(
                task_id='trigger_live_pipeline',
                trigger_dag_id='knowledge_pipeline_live',
                wait_for_completion=False,
            )
            generation >> check_trigger >> trigger_live
        else:
            flag = ' --demo' if mode == 'demo' else ''
            ingestion_flag = '--demo' if mode == 'demo' else '--generated'
            ingestion = task('ingestion', f'scripts/fetch_live.py {ingestion_flag}', allow_partial=True)
            silver = task('load_to_silver', f'-m knowledge_pipeline.silver.load{flag}')
            gold = task('build_gold', f'-m knowledge_pipeline.gold.build{flag}')
            ingestion >> silver >> gold

    return dag


demo_dag = create_pipeline('demo')
generated_dag = create_pipeline('generated')
