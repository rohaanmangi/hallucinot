import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.agent.checkpointer import open_checkpointer
from app.core.config import get_settings
from app.core.database import close_engine, create_engine, create_session_factory


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    engine = create_engine(settings)
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = create_session_factory(engine)
    app.state.scan_tasks = {}
    app.state.scan_semaphore = asyncio.Semaphore(1)
    try:
        async with open_checkpointer(settings) as checkpointer:
            app.state.agent_checkpointer = checkpointer
            yield
    finally:
        pending = [task for task in app.state.scan_tasks.values() if task is not None]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        await close_engine(engine)
