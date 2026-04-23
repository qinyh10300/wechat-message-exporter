import os
import requests
from pathlib import Path

def load_parent_env() -> None:
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()

        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]

        os.environ.setdefault(key, value)

load_parent_env()

def check_quota():
    """查询当前 API Key 的额度使用情况"""
    api_key = os.getenv("OPENROUTER_API_KEY")
    if not api_key:
        print("错误：未设置 OPENROUTER_API_KEY 环境变量")
        return

    response = requests.get(
        "https://openrouter.ai/api/v1/key",
        headers={"Authorization": f"Bearer {api_key}"},
    )

    if response.status_code != 200:
        print(f"查询失败，状态码：{response.status_code}")
        return

    data = response.json().get("data", {})
    limit = data.get("limit")
    remaining = data.get("limit_remaining")
    usage_monthly = data.get("usage_monthly", 0)
    usage_total = data.get("usage", 0)

    print("=" * 40)
    print(" OpenRouter 额度查询")
    print("=" * 40)

    if limit is not None:
        print(f" 月度额度上限 : ${limit:.2f}")
    else:
        print(f" 月度额度上限 : 无限制")

    if remaining is not None:
        print(f" 本月剩余额度 : ${remaining:.2f}")

    print(f" 本月已使用 : ${usage_monthly:.4f}")
    print(f" 累计总使用 : ${usage_total:.4f}")
    print("=" * 40)

    # 额度预警
    if limit and remaining is not None and remaining < limit * 0.2:
        print(" ⚠ 警告：本月剩余额度不足 20%，请注意控制用量！")

if __name__ == "__main__":
    check_quota()
