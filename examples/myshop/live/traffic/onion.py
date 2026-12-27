"""Allow only aggregate, expected evidence from the ephemeral onion stream."""

from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator

from panicless.models import Record
from panicless.page import page
from panicless.stream.model import SIZE, WARMUP, Phase

from ..runner import write_json
from .proof import OrderPauseCheck, PauseCheck


class Incomplete(Record):
    stage: Literal[
        "source", "delivery", "visit", "counts", "learning", "recognition", "guard", "orders"
    ]
    cause: Literal["timeout", "transport", "mismatch", "outlier", "timing"]
    groups: int = Field(ge=0, le=9)

    @model_validator(mode="after")
    def check_phase(self) -> Self:
        if self.cause == "timing" and (self.stage, self.groups) != ("recognition", 9):
            raise ValueError("Unexpected recovery evidence")
        if self.cause == "outlier" and (self.stage, self.groups) != ("learning", WARMUP):
            raise ValueError("Unexpected warmup evidence")
        return self


class LearningResult(Record):
    ingress: Literal["onion"]
    groups: int = Field(ge=0)
    requests: int = Field(ge=0)
    learned: int = Field(ge=0)
    excluded: int = Field(ge=0)
    alerts: int = Field(ge=0)
    cooldown: PauseCheck
    order_cooldown: OrderPauseCheck
    total_requests: Literal[220]
    total_alerts: Literal[2]
    phases: list[Phase] = Field(max_length=9)


def evidence(base: Path, raw: dict):
    result = LearningResult.model_validate(raw)
    if (
        result.phases != ["learning"] * 4 + ["ready", "watch", "alert", "recovering", "recovered"]
        or result.groups != len(result.phases)
        or result.requests != result.groups * SIZE
        or result.learned != WARMUP
        or result.excluded != 4
        or result.alerts != 1
    ):
        raise ValueError("Unexpected learning sequence")
    write_json(base / "onion-traffic.json", result.model_dump())
    document = page(
        "MyShop · Наблюдение onion",
        "MyShop · Изолированная сеть Tor",
        f"""<h1>Профиль восстановился</h1>
<p>За {result.requests} запросов модель обнаружила одно изменение состава трафика.
Все девять покупок и выгрузок прошли. Правила доступа не менялись.</p>
<h2>Что увидела модель</h2>
<ol>
<li>В первых пяти группах по 10 из 20 запросов приходилось на каталог.</li>
<li>В двух следующих группах остался один такой запрос.
После первого сигнала модель дождалась повторения и отметила отклонение.</li>
<li>Две группы с обычным составом закрыли отклонение. Эталон остался прежним.</li>
</ol>
<h2>Проверка автопаузы</h2>
<p>Ещё 20 запросов проверили отдельно. После трёх отказов экспорта прокси
дважды вернул 429 до магазина. Остаток паузы снизился с {result.cooldown.retry_after[0]}
до {result.cooldown.retry_after[1]} с. В той же сессии прошла покупка, в сессии менеджера
обе выгрузки вернули 200. Через 15 с магазин снова сам проверил права и ответил 403.</p>
<h2>Заказы</h2>
<p>Ещё в 20 запросах проверили две паузы. Попытки открыть список со старой
сессией дали 401 × 3 → 429. Повторный вход сразу вернул доступ.
Попытки оформить заказ с неверным количеством дали 422 × 3 → 429.
После исправления магазин создал один заказ. Другой покупатель не попал под паузу.</p>
<p>Всего {result.total_requests} запросов, 11 заказов и четыре остановленных повтора.
Вторая тревога связана с двумя сериями контрольных отказов. Они не вошли в эталон.</p>
<aside>Проверка с синтетическими заказами в частной сети.
Временный профиль хранится только до завершения прогона.</aside>""",
    )
    (base / "onion-traffic.html").write_text(document, encoding="utf-8")
