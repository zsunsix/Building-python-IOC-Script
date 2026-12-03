from enum import StrEnum


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    MANAGER = "manager"
    ADMIN = "admin"


# Hierarquia: cada papel herda as permissões dos anteriores.
_RANK = {Role.VIEWER: 0, Role.ANALYST: 1, Role.MANAGER: 2, Role.ADMIN: 3}


def has_role(user_role: Role | str, required: Role) -> bool:
    return _RANK[Role(user_role)] >= _RANK[required]
