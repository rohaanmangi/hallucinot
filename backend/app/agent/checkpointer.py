from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager

from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from sqlalchemy.engine import make_url

from app.core.config import Settings


def postgres_conninfo(settings: Settings) -> str:
    url = make_url(settings.database_url.get_secret_value())
    return url.set(drivername="postgresql").render_as_string(hide_password=False)


@asynccontextmanager
async def open_checkpointer(settings: Settings) -> AsyncIterator[AsyncPostgresSaver]:
    stack = AsyncExitStack()
    try:
        try:
            checkpointer = await stack.enter_async_context(
                AsyncPostgresSaver.from_conn_string(
                    postgres_conninfo(settings),
                    serde=JsonPlusSerializer(allowed_msgpack_modules=None),
                )
            )
            await checkpointer.setup()
        except Exception as error:
            failure_type = type(error).__name__
            raise RuntimeError(
                "Could not initialize PostgreSQL conversation memory. "
                f"Check database connectivity and schema permissions ({failure_type})."
            ) from None
        yield checkpointer
    finally:
        await stack.aclose()
