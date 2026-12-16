from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    MYSQL_HOST: str = "mysql"
    MYSQL_PORT: int = 3306
    MYSQL_USER: str = "incident_app"
    MYSQL_PASSWORD: str = ""
    MYSQL_DATABASE: str = "incident_platform"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
