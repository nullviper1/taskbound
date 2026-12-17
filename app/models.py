"""Wire types shared by the agent, authorization service and receiver."""

from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9.-]{1,47}$")]
Opaque = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{43}$")]
Hash = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Positive = Annotated[int, Field(ge=1, le=2147483647)]
Timestamp = Annotated[int, Field(ge=1, le=4102444800)]
Pem = Annotated[str, Field(min_length=1, max_length=512)]
State = Literal["pending", "approved", "active", "rotating", "revoked"]
ISSUER = "urn:taskbound:issuer"
AUDIENCE = "urn:taskbound:workbench"


class Wire(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Context(Wire):
    task: Name
    audience: str = Field(pattern=r"^urn:taskbound:[a-z0-9-]{1,40}$")
    resource: Name
    action: Name

    @property
    def scope(self) -> str:
        return self.resource + ":" + self.action


class Subject(Wire):
    agent_id: Name


class Registration(Subject):
    public_key: Pem


class Pin(Subject):
    version: Positive
    thumbprint: Opaque


class Identity(Pin):
    state: State
    revision: int = Field(ge=0)


class Rotation(Registration):
    version: Positive


class Policy(Subject):
    version: Positive
    revision: int = Field(ge=0)
    allow: list[Context] = Field(max_length=16)


class Revoke(Subject):
    jti: Opaque | None = None


class Revoked(Wire):
    revoked: bool


class Intent(Subject):
    purpose: Literal["activate", "grant", "execute"]
    context: Context | None = None

    @model_validator(mode="after")
    def check_context(self) -> Self:
        if (self.purpose == "activate") != (self.context is None):
            raise ValueError("intent and context disagree")
        return self


class Envelope(Wire):
    intent: Intent
    version: Positive
    revision: int = Field(ge=0)
    thumbprint: Opaque
    nonce: Opaque
    trace_id: Opaque
    expires_at: Timestamp
    binding: Hash | None


class Proof(Wire):
    challenge: Envelope
    signature: str = Field(max_length=180)


class Execution(Proof):
    public_key: Pem


class Confirmation(Wire):
    jkt: Opaque


class Claims(Wire):
    iss: str
    sub: Name
    client_id: Name
    aud: str
    jti: Opaque
    iat: Timestamp
    nbf: Timestamp
    exp: Timestamp
    task: Name
    resource: Name
    action: Name
    scope: str
    ver: Positive
    rev: int = Field(ge=0)
    trace_id: Opaque
    cnf: Confirmation

    def context(self) -> Context:
        return Context(
            task=self.task, resource=self.resource, action=self.action, audience=self.aud
        )


class Grant(Wire):
    access_token: str = Field(repr=False)
    jti: Opaque
    expires_at: Timestamp
    trace_id: Opaque


class Query(Wire):
    jti: Opaque
    digest: Hash
    request_id: Opaque


class Status(Wire):
    request_id: Opaque
    active: bool


class Outcome(Wire):
    trace_id: Opaque
    receipt: Opaque
    applied: bool
    result: dict[str, Any]


class Failure(Wire):
    code: str = Field(pattern=r"^[a-z_]{2,50}$")
    trace_id: Opaque
