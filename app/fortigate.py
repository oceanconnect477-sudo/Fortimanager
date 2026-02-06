from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

import httpx


@dataclass
class DeviceAuth:
    username: str
    password_or_token: str
    auth_type: str


class FortiGateClient:
    def __init__(self, host: str, port: int, auth: DeviceAuth, verify_ssl: bool = False):
        self.base_url = f"https://{host}:{port}"
        self.auth = auth
        self.verify_ssl = verify_ssl
        self.cookies = httpx.Cookies()

    async def _login_if_needed(self, client: httpx.AsyncClient) -> None:
        if self.auth.auth_type == "token":
            return
        if self.cookies:
            return
        payload = {"username": self.auth.username, "secretkey": self.auth.password_or_token}
        response = await client.post(f"{self.base_url}/logincheck", data=payload)
        response.raise_for_status()
        self.cookies = response.cookies

    def _headers(self) -> Dict[str, str]:
        if self.auth.auth_type == "token":
            return {"Authorization": f"Bearer {self.auth.password_or_token}"}
        return {}

    async def request(self, method: str, path: str, params: Optional[Dict[str, Any]] = None, json: Optional[Dict[str, Any]] = None) -> httpx.Response:
        async with httpx.AsyncClient(verify=self.verify_ssl, timeout=10.0) as client:
            await self._login_if_needed(client)
            response = await client.request(
                method,
                f"{self.base_url}{path}",
                headers=self._headers(),
                params=params,
                json=json,
                cookies=self.cookies,
            )
            if response.status_code != 404:
                response.raise_for_status()
            return response

    async def timed_get(self, path: str) -> float:
        start = time.perf_counter()
        async with httpx.AsyncClient(verify=self.verify_ssl, timeout=10.0) as client:
            await self._login_if_needed(client)
            response = await client.get(
                f"{self.base_url}{path}",
                headers=self._headers(),
                cookies=self.cookies,
            )
            if response.status_code != 404:
                response.raise_for_status()
        return (time.perf_counter() - start) * 1000

    async def get_json(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        response = await self.request("GET", path, params=params)
        if response.status_code == 404:
            return {"http_status": 404}
        return response.json()

    async def post_json(self, path: str, payload: Dict[str, Any], params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        response = await self.request("POST", path, params=params, json=payload)
        return response.json()

    async def put_json(self, path: str, payload: Dict[str, Any], params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        response = await self.request("PUT", path, params=params, json=payload)
        return response.json()

    async def download_backup(self) -> bytes:
        response = await self.request("GET", "/api/v2/monitor/system/config/backup", params={"scope": "global"})
        return response.content
