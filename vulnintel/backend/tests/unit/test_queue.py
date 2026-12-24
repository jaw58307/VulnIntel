from app.pipeline.queue import MessageQueue


def test_queue_is_an_interface() -> None:
    assert hasattr(MessageQueue, "publish")
    assert hasattr(MessageQueue, "read")
