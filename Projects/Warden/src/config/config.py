"""WARDEN - YAML Configuration Management."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any, Optional

import yaml


logger = logging.getLogger(__name__)


class Config:
    """WARDEN configuration manager."""
    
    DEFAULT_CONFIG_PATHS = [
        "/etc/warden/warden.yaml",
        "/etc/warden/warden.yml",
        "~/.config/warden/warden.yaml",
        "./warden.yaml",
        "./warden.yml",
    ]
    
    def __init__(self, config_path: Optional[str] = None):
        """Initialize configuration.

        Args:
            config_path: Path to config file, or None to search default paths
        """
        self.config_path = config_path
        self._data: dict[str, Any] = {}
        self._loaded = False

    def load(self) -> dict[str, Any]:
        """Load configuration from file.

        Returns:
            Configuration dict
        """
        path = self._find_config()
        if path:
            with open(path, 'r') as f:
                self._data = yaml.safe_load(f) or {}
            self._loaded = True
            logger.info("Loaded config from %s", path)
        else:
            logger.warning("No config file found, using defaults")
            self._data = self._default_config()
            self._loaded = True
        
        # Expand environment variables
        self._expand_env_vars()
        
        return self._data

    def _find_config(self) -> Optional[str]:
        """Find config file in default paths.

        Returns:
            Path to config file or None
        """
        if self.config_path:
            if Path(self.config_path).exists():
                return self.config_path
            return None
        
        for path in self.DEFAULT_CONFIG_PATHS:
            path = os.path.expanduser(path)
            if Path(path).exists():
                return path
        
        return None

    def _expand_env_vars(self) -> None:
        """Expand environment variables in config values.

        Supports ${VAR} and $VAR syntax.
        """
        self._data = self._expand_dict(self._data)

    def _expand_dict(self, d: dict[str, Any]) -> dict[str, Any]:
        """Recursively expand env vars in dict."""
        result = {}
        for k, v in d.items():
            if isinstance(v, str):
                result[k] = self._expand_string(v)
            elif isinstance(v, dict):
                result[k] = self._expand_dict(v)
            elif isinstance(v, list):
                result[k] = [self._expand_string(item) if isinstance(item, str) else item for item in v]
            else:
                result[k] = v
        return result

    def _expand_string(self, s: str) -> str:
        """Expand environment variables in string.

        Supports ${VAR} and $VAR syntax.
        """
        # ${VAR} pattern
        pattern = r'\$\{([^}]+)\}'
        
        def replace_env(match):
            var_name = match.group(1)
            return os.environ.get(var_name, match.group(0))
        
        result = re.sub(pattern, replace_env, s)
        
        # $VAR pattern (simple)
        pattern2 = r'\$([A-Za-z_][A-Za-z0-9_]*)'
        
        def replace_env2(match):
            var_name = match.group(1)
            return os.environ.get(var_name, match.group(0))
        
        result = re.sub(pattern2, replace_env2, result)
        
        return result

    def _default_config(self) -> dict[str, Any]:
        """Return default configuration."""
        return {
            "warden": {
                "probe_mode": ["syscall", "network", "file"],
                "buffer_size": 4096,
                "flush_interval": 5,
                "rules_dir": "/etc/warden/rules",
            },
            "alert": {
                "telegram": {
                    "enabled": False,
                    "chat_id": "",
                    "bot_token": "",
                },
                "webhook": {
                    "enabled": False,
                    "url": "",
                },
            },
            "log": {
                "level": "INFO",
                "file": "/var/log/warden/warden.log",
            },
        }

    def get(self, key: str, default: Any = None) -> Any:
        """Get config value by dot-notation key.

        Args:
            key: Dot-notation key (e.g., "alert.telegram.enabled")
            default: Default value if key not found
            
        Returns:
            Config value or default
        """
        if not self._loaded:
            self.load()
        
        keys = key.split(".")
        value = self._data
        
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        
        return value

    def get_warden_config(self) -> dict[str, Any]:
        """Get warden section of config."""
        if not self._loaded:
            self.load()
        return self._data.get("warden", {})

    def get_alert_config(self) -> dict[str, Any]:
        """Get alert section of config."""
        if not self._loaded:
            self.load()
        return self._data.get("alert", {})

    def get_log_config(self) -> dict[str, Any]:
        """Get log section of config."""
        if not self._loaded:
            self.load()
        return self._data.get("log", {})

    def save(self, path: Optional[str] = None) -> None:
        """Save configuration to file.

        Args:
            path: Path to save to, uses config_path if not provided
        """
        if not self._loaded:
            self.load()
        
        save_path = path or self.config_path
        if not save_path:
            raise ValueError("No config path specified")
        
        with open(save_path, 'w') as f:
            yaml.dump(self._data, f, default_flow_style=False)
        
        logger.info("Saved config to %s", save_path)

    @property
    def is_loaded(self) -> bool:
        """Check if config is loaded."""
        return self._loaded