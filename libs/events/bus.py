"""Barramento de eventos. KafkaBus em produção, InMemoryBus em testes/dev."""

import json
from collections import defaultdict, deque
from collections.abc import Iterator
from typing import Any, Protocol

from libs.common.config import Settings

TOPIC_RAW_EVENTS = "raw-events"
TOPIC_DETECTIONS = "detections"
TOPIC_ALERTS = "alerts"
TOPIC_RESPONSE = "response"
TOPICS = (TOPIC_RAW_EVENTS, TOPIC_DETECTIONS, TOPIC_ALERTS, TOPIC_RESPONSE)


class EventBus(Protocol):
    def publish(self, topic: str, message: dict[str, Any]) -> None: ...
    def consume(self, topic: str, group_id: str) -> Iterator[dict[str, Any] | None]:
        """Gera mensagens. O KafkaBus gera None quando fica ~1 s ocioso, para o consumidor
        poder fazer tarefas periódicas (ex.: descarregar buffers)."""
        ...


class InMemoryBus:
    def __init__(self) -> None:
        self.queues: dict[str, deque] = defaultdict(deque)

    def publish(self, topic: str, message: dict[str, Any]) -> None:
        self.queues[topic].append(message)

    def consume(self, topic: str, group_id: str) -> Iterator[dict[str, Any]]:
        q = self.queues[topic]
        while q:
            yield q.popleft()


class KafkaBus:
    def __init__(self, bootstrap: str) -> None:
        from kafka import KafkaProducer  # import tardio: kafka só é exigido quando usado

        self.bootstrap = bootstrap
        self.producer = KafkaProducer(
            bootstrap_servers=bootstrap,
            value_serializer=lambda v: json.dumps(v, default=str).encode(),
        )

    def publish(self, topic: str, message: dict[str, Any]) -> None:
        self.producer.send(topic, message)
        self.producer.flush()

    def consume(self, topic: str, group_id: str) -> Iterator[dict[str, Any]]:
        from kafka import KafkaConsumer

        consumer = KafkaConsumer(
            topic,
            bootstrap_servers=self.bootstrap,
            group_id=group_id,
            auto_offset_reset="earliest",
            value_deserializer=lambda b: json.loads(b.decode()),
        )
        while True:
            batches = consumer.poll(timeout_ms=1000)
            if not batches:
                yield None
                continue
            for records in batches.values():
                for record in records:
                    yield record.value


def build_bus(settings: Settings) -> EventBus:
    if settings.event_bus == "kafka":
        return KafkaBus(settings.kafka_bootstrap)
    return InMemoryBus()
