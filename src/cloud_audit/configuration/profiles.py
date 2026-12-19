"""Доверенные S3-подключения сервера. Параметры запроса не определяют сетевой адрес."""
from dataclasses import dataclass
import json
import re

from cloud_audit.errors import ConfigurationError
from cloud_audit.models.scanning import ScanTarget


@dataclass(frozen=True)
class StorageProfile:
    """Разрешённые цели и параметры клиента одного S3 endpoint."""
    endpoint: str
    region: str
    addressing_style: str
    targets: dict[str, ScanTarget]


def _unique(items):
    """Отклоняет неоднозначные JSON-конфигурации."""
    if len(dict(items)) != len(items):
        raise ValueError
    return dict(items)


def load_profiles(env):
    """Дополняет прежнюю конфигурацию VK явными профилями без облачных секретов."""
    raw = env.get('CLOUD_AUDIT_S3_PROFILES') or '{}'
    try:
        entries = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(entries, dict):
            raise ValueError
        legacy = env.get('CLOUD_AUDIT_ALLOWED_BUCKETS', '').strip()
        if legacy:
            if 'vk_cloud' in entries:
                raise ValueError
            entries['vk_cloud'] = dict(endpoint='https://hb.ru-msk.vkcloud-storage.ru',
                                       region='us-east-1', buckets=[s.strip() for s in legacy.split(',')])
        if not entries:
            raise ValueError
        profiles = {}
        for name, item in entries.items():
            if not re.fullmatch('[a-z][a-z0-9_-]{0,62}', name) or not isinstance(item, dict):
                raise ValueError
            if item.keys() - {'endpoint', 'region', 'buckets', 'addressing_style'}:
                raise ValueError
            endpoint, region, buckets = item['endpoint'], item['region'], item['buckets']
            style = item.get('addressing_style', 'path')
            if not re.fullmatch(r'https://[a-zA-Z0-9][a-zA-Z0-9.-]{0,251}[a-zA-Z0-9](?::443)?/?', endpoint):
                raise ValueError
            if not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9-]{0,62}', region) or style not in ('path', 'virtual'):
                raise ValueError
            if not isinstance(buckets, list) or not buckets or len(set(buckets)) != len(buckets):
                raise ValueError
            targets = {bucket: ScanTarget(bucket) for bucket in buckets}
            profiles[name] = StorageProfile(endpoint.lower().rstrip('/').removesuffix(':443'), region, style, targets)
        return profiles
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ConfigurationError('Invalid CLOUD_AUDIT_S3_PROFILES or CLOUD_AUDIT_ALLOWED_BUCKETS') from None
