"""Allow only aggregate, expected evidence from the ephemeral onion stream."""

from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator

from panicless.models import Record
from panicless.page import page
from panicless.stream.model import SIZE, WARMUP, Phase

from ..runner import write_json
from .proof import OrderPauseCheck, PauseCheck

LEARNING_LIMIT = 10
RETURN_LIMIT = 6
MAX_GROUPS = LEARNING_LIMIT + 2 + RETURN_LIMIT


class TimingCounts(Record):
    """Mutually exclusive groups, never individual durations or request rates."""

    pace: int = Field(ge=0, le=RETURN_LIMIT)
    latency: int = Field(ge=0, le=RETURN_LIMIT)
    both: int = Field(ge=0, le=RETURN_LIMIT)

    @property
    def total(self) -> int:
        return self.pace + self.latency + self.both

    def summary(self) -> str:
        return (
            f"Групп, в которых вырос только темп запросов, — {self.pace}. "
            f"Только время обработки у шлюза (p90) — {self.latency}. "
            f"Оба показателя — {self.both}."
        )


class Incomplete(Record):
    stage: Literal[
        "source", "delivery", "visit", "counts", "learning", "recognition", "guard", "orders"
    ]
    cause: Literal["timeout", "transport", "mismatch", "outlier", "timing"]
    groups: int = Field(ge=0, le=MAX_GROUPS + 2)
    timing: TimingCounts | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def check_phase(self) -> Self:
        # Six attempts without two consecutive calm groups require at least
        # three groups with a timing change. Never accept a missing explanation.
        if self.cause == "timing" and not (
            self.stage == "recognition"
            and WARMUP + 2 + RETURN_LIMIT <= self.groups <= MAX_GROUPS
            and self.timing is not None
            and RETURN_LIMIT // 2 <= self.timing.total <= RETURN_LIMIT
        ):
            raise ValueError("Unexpected recovery evidence")
        if self.timing is not None and self.cause != "timing":
            raise ValueError("Unexpected timing counts")
        if self.cause == "outlier" and (self.stage, self.groups) != ("learning", LEARNING_LIMIT):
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
    total_requests: int = Field(ge=0)
    total_alerts: Literal[2]
    timing: TimingCounts | None = Field(default=None, exclude_if=lambda value: value is None)
    phases: list[Phase] = Field(min_length=WARMUP + 4, max_length=MAX_GROUPS)

    @property
    def intake(self) -> int:
        return self.phases.index("ready") + 1

    @model_validator(mode="after")
    def check_phases(self) -> Self:
        ready = self.intake
        first = self.phases[: ready - 1]
        recovery = self.phases[ready + 2 :]
        if (
            ready > LEARNING_LIMIT
            or first.count("learning") != WARMUP - 1
            or set(first) - {"learning", "outlier"}
            or self.phases[ready : ready + 2] != ["watch", "alert"]
            or not 2 <= len(recovery) <= RETURN_LIMIT
            or recovery[-2:] != ["recovering", "recovered"]
            or recovery.count("alert") != (self.timing.total if self.timing else 0)
            or (self.timing is not None and not self.timing.total)
            or set(recovery[:-2]) - {"alert", "recovering"}
            or any(a == b == "recovering" for a, b in zip(recovery, recovery[1:], strict=False))
            or self.groups != len(self.phases)
            or self.requests != self.groups * SIZE
            or self.total_requests != (self.groups + 2) * SIZE
            or self.learned != WARMUP
            or self.excluded != self.groups - WARMUP
            or self.alerts != 1
        ):
            raise ValueError("Unexpected learning sequence")
        return self


def evidence(base: Path, raw: dict):
    result = LearningResult.model_validate(raw)
    write_json(base / "onion-traffic.json", result.model_dump())
    document = page(
        "MyShop · Наблюдение onion",
        "MyShop · Изолированная сеть Tor",
        f"""<h1>Профиль восстановился</h1>
<p>За {result.requests} запросов модель обнаружила одно изменение состава трафика.
Покупок с проверкой выгрузки — {result.groups}. Правила доступа не менялись.</p>
<h2>Что увидела модель</h2>
<ol>
<li>На обучение ушло групп — {result.intake}. Из них принято {WARMUP},
исключено из-за колебаний времени {result.intake - WARMUP}.
В каждой группе по 10 из 20 запросов приходилось на каталог.</li>
<li>В двух следующих группах остался один такой запрос.
После первого сигнала модель дождалась повторения и отметила отклонение.</li>
<li>После возврата к обычному составу проверено групп — {result.groups - result.intake - 2}.
{result.timing.summary() if result.timing else "Темп и время обработки в норме."}
Две спокойные группы подряд закрыли отклонение. Эталон остался прежним.</li>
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
<p>Всего запросов — {result.total_requests}, заказов — {result.groups + 2}.
Прокси остановил четыре повтора.
Вторая тревога связана с двумя сериями контрольных отказов. Они не вошли в эталон.</p>
<aside>Проверка с синтетическими заказами в частной сети.
Временный профиль хранится только до завершения прогона.</aside>""",
    )
    (base / "onion-traffic.html").write_text(document, encoding="utf-8")
