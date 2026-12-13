from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, ConfigDict, field_serializer


class CustomModel(BaseModel):
    """Shared Pydantic v2 base model with standardized UTC datetime serialization."""

    model_config = ConfigDict(populate_by_name=True, from_attributes=True)

    @field_serializer("*", when_used="json", check_fields=False)
    def _serialize_datetimes(self, value: Any) -> Any:
        if isinstance(value, datetime):
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            return value.astimezone(timezone.utc).isoformat()
        return value
