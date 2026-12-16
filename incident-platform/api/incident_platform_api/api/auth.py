from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from incident_platform_api.core.database import get_db
from incident_platform_api.models.operator import User
from incident_platform_api.schemas.auth import (
    AuthResponse,
    CreateUserRequest,
    InvitationAcceptRequest,
    InvitationCreateRequest,
    LoginRequest,
    LogoutResponse,
    RoleUpdateRequest,
    SignupRequest,
    UserResponse,
)
from incident_platform_api.services import invitations as invitation_service
from incident_platform_api.services.auth_service import (
    DuplicateEmailError,
    InvalidCredentialsError,
    InvalidTokenError,
    SignupNotAllowedError,
    authenticate_token,
    create_session,
    login,
    logout,
    role_allows,
    signup,
    signup_role,
)


router = APIRouter(prefix="/api/auth", tags=["Auth"])
bearer_scheme = HTTPBearer(
    auto_error=False,
    bearerFormat="JWT",
    description="Enter the access token returned by `/api/auth/login` or `/api/auth/signup`.",
)


def get_bearer_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> str:
    if credentials is None or credentials.scheme.casefold() != "bearer":
        raise _authentication_error()
    return credentials.credentials


def get_current_user(
    token: str = Depends(get_bearer_token),
    db: Session = Depends(get_db),
) -> User:
    try:
        return authenticate_token(db, token)
    except InvalidTokenError as exc:
        raise _authentication_error() from exc


def _require(role: str):
    def dependency(user: User = Depends(get_current_user)) -> User:
        if not role_allows(user.role, role):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"This action requires the '{role}' role",
            )
        return user

    dependency.__name__ = f"require_{role}"
    return dependency


require_viewer = _require("viewer")
require_approver = _require("approver")
require_admin = _require("admin")


def _create_user(db: Session, payload, role: str) -> User:
    try:
        return signup(db, payload.name, payload.email, payload.password, role=role)
    except DuplicateEmailError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid email address",
        ) from exc


@router.post("/signup", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def signup_user(payload: SignupRequest, db: Session = Depends(get_db)) -> AuthResponse:
    """Self sign-up: open for the first (admin) account, then invite-code only."""
    try:
        role = signup_role(db, payload.invite_code)
    except SignupNotAllowedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Sign-up is closed. Ask an administrator for an invitation.",
        ) from exc
    user = _create_user(db, payload, role)
    token = create_session(db, user)
    return AuthResponse(access_token=token, user=UserResponse.model_validate(user))


@router.post("/login", response_model=AuthResponse)
def login_user(payload: LoginRequest, db: Session = Depends(get_db)) -> AuthResponse:
    try:
        user, token = login(db, payload.email, payload.password)
    except InvalidCredentialsError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    return AuthResponse(access_token=token, user=UserResponse.model_validate(user))


@router.get("/me", response_model=UserResponse)
def read_current_user(user: User = Depends(get_current_user)) -> User:
    return user


@router.post("/logout", response_model=LogoutResponse)
def logout_user(
    token: str = Depends(get_bearer_token),
    db: Session = Depends(get_db),
) -> LogoutResponse:
    try:
        logout(db, token)
    except InvalidTokenError as exc:
        raise _authentication_error() from exc
    return LogoutResponse(detail="Logged out")


@router.get("/users", response_model=list[UserResponse])
def list_users(
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
) -> list[User]:
    return db.query(User).order_by(User.id).all()


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: CreateUserRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
) -> User:
    return _create_user(db, payload, payload.role)


@router.put("/users/{user_id}/role", response_model=UserResponse)
def update_user_role(
    user_id: int,
    payload: RoleUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if user.id == admin.id and payload.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Administrators cannot remove their own admin role",
        )
    user.role = payload.role
    db.commit()
    db.refresh(user)
    return user


@router.post("/invitations", status_code=status.HTTP_201_CREATED)
def invite_operator(
    payload: InvitationCreateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    """Email a single-use invitation link. No password ever passes through the admin."""
    try:
        result = invitation_service.create(db, email=payload.email, role=payload.role, invited_by=admin.email)
    except invitation_service.InvitationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid email address") from exc
    db.commit()
    return result


@router.get("/invitations")
def list_invitations(
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
) -> list[dict]:
    return invitation_service.list_all(db)


@router.delete("/invitations/{invitation_id}")
def revoke_invitation(
    invitation_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
) -> dict:
    from incident_agents import app_registry
    try:
        result = invitation_service.revoke(db, invitation_id)
    except app_registry.NotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except invitation_service.InvitationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    db.commit()
    return result


@router.get("/invitations/accept/{token}")
def peek_invitation(token: str, db: Session = Depends(get_db)) -> dict:
    """Welcome-page preview: email and role, so the recipient knows what they are activating."""
    try:
        return invitation_service.peek(db, token)
    except invitation_service.InvitationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc


@router.post("/invitations/accept", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def accept_invitation(payload: InvitationAcceptRequest, db: Session = Depends(get_db)) -> AuthResponse:
    """Consume the single-use link: create the account and sign the operator in."""
    try:
        user = invitation_service.accept(db, payload.token, name=payload.name, password=payload.password)
    except invitation_service.InvitationError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    token = create_session(db, user)
    db.commit()
    return AuthResponse(access_token=token, user=UserResponse.model_validate(user))


def _authentication_error() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid authentication credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
