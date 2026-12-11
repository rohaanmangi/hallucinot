from sqlalchemy import engine_from_config, pool

from alembic import context
from app.core.config import get_settings
from app.db import models  # noqa: F401
from app.db.base import Base

config = context.config
settings = get_settings()
config.set_main_option(
    "sqlalchemy.url", settings.database_url.get_secret_value().replace("%", "%%")
)
target_metadata = Base.metadata


def include_name(name: str, type_: str, parent_names: dict[str, str | None]) -> bool:
    """Keep legacy application tables intact while adopting additive new tables."""
    if type_ == "table":
        table_key = parent_names.get("schema_qualified_table_name", name)
        return table_key in target_metadata.tables or (
            name in target_metadata.tables and parent_names.get("schema_name") in {None, "public"}
        )
    return True


def run_migrations_offline() -> None:
    """Run Alembic without opening a database connection."""
    context.configure(
        url=settings.database_url.get_secret_value(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        include_name=include_name,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run Alembic through SQLAlchemy's synchronous psycopg driver."""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    try:
        with connectable.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                compare_type=True,
                include_name=include_name,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
