# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 GeniusLv2006 and contributors

from __future__ import annotations

import asyncio
import inspect
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from telethon import functions, types
from telethon.sessions import StringSession

from tg_pm_gatekeeper.config import ConfigurationError
from tg_pm_gatekeeper.crypto import IdentifierProtector
from tg_pm_gatekeeper.message_facts import LINK_BUTTON_TYPES
from tg_pm_gatekeeper.operator_controls import OperatorCaseControl, OperatorControls
from tg_pm_gatekeeper.restriction_actions import (
    RestrictionActions,
    RestrictionReleaseResult,
)
from tg_pm_gatekeeper.service import GatekeeperService, TextStyleSpan
from tg_pm_gatekeeper.states import SenderStatus
from tg_pm_gatekeeper.store import DialogSnapshot, StateStore
from tg_pm_gatekeeper.telegram_adapter import (
    BoundedStringSession,
    TelegramActions,
    TelegramAdapter,
    UpdateLoopStalledError,
    UpdateStallDetector,
    facts_from_message,
    formatting_entities_from_spans,
    input_peer_from_sender,
    load_denylist,
    message_timestamp,
    reply_to_message_id,
    write_runtime_heartbeat,
)


def temporary_store(test: unittest.TestCase) -> StateStore:
    directory = test.enterContext(tempfile.TemporaryDirectory())
    store = StateStore(Path(directory) / "state.sqlite3")
    test.addCleanup(store.close)
    return store


class BoundedStringSessionTests(unittest.TestCase):
    def test_entity_cache_is_bounded_and_replaces_existing_peer(self) -> None:
        session = BoundedStringSession(entity_limit=2)
        session.process_entities(
            [
                types.User(id=1, access_hash=11, first_name="one"),
                types.User(id=2, access_hash=22, first_name="two"),
            ]
        )
        session.get_input_entity(1)
        session.process_entities([types.User(id=1, access_hash=111, first_name="changed")])
        session.process_entities([types.User(id=3, access_hash=33)])

        self.assertEqual(session.entity_count, 2)
        self.assertEqual(session.entity_evictions, 1)
        self.assertEqual(session.get_input_entity(1).access_hash, 111)
        with self.assertRaises(ValueError):
            session.get_input_entity(2)
        with self.assertRaises(ValueError):
            session.get_input_entity("cached-name")
        self.assertNotIn("one", repr(session._entities))

    def test_non_user_entities_are_not_cached(self) -> None:
        session = BoundedStringSession(entity_limit=2)
        session.process_entities(
            [
                types.InputPeerChat(chat_id=10),
                types.InputPeerChannel(channel_id=20, access_hash=22),
            ]
        )

        self.assertEqual(session.entity_count, 0)

    def test_string_session_authorization_fields_are_preserved(self) -> None:
        source = StringSessionTests.make_string_session()
        session = BoundedStringSession(source)
        self.assertEqual(session.dc_id, 2)
        self.assertEqual(session.port, 443)
        self.assertEqual(session.server_address, "149.154.167.50")


class StringSessionTests(unittest.TestCase):
    @staticmethod
    def make_string_session() -> str:
        session = StringSession()
        session.set_dc(2, "149.154.167.50", 443)
        from telethon.crypto import AuthKey

        session.auth_key = AuthKey(b"k" * 256)
        return session.save()


class TelegramAdapterTests(unittest.TestCase):
    def message(self, **overrides):
        values = {
            "message": "",
            "entities": [],
            "reply_markup": None,
            "media": None,
            "fwd_from": None,
            "via_bot_id": None,
            "reply_to": None,
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    def test_url_entity_without_scheme_is_detected(self) -> None:
        text = "看看 t.me/spam"
        facts = facts_from_message(
            self.message(
                message=text,
                entities=[types.MessageEntityUrl(offset=3, length=9)],
            )
        )
        self.assertIn("t.me/spam", facts.urls)

    def test_url_button_is_detected_structurally(self) -> None:
        markup = types.ReplyInlineMarkup(
            rows=[
                types.KeyboardInlineButtonRow(
                    buttons=[
                        types.KeyboardInlineButton(
                            "open", types.InlineButtonTypeUrl("https://bad.invalid")
                        )
                    ]
                )
            ]
        )
        facts = facts_from_message(self.message(reply_markup=markup))
        self.assertTrue(facts.has_link_button)
        self.assertEqual(facts.link_button_count, 1)
        self.assertIn("bad.invalid", facts.domains)
        self.assertEqual(facts.button_urls, ("https://bad.invalid",))

    def test_every_link_button_type_is_detected(self) -> None:
        inline = types.ReplyInlineMarkup(
            rows=[
                types.KeyboardInlineButtonRow(
                    buttons=[
                        types.KeyboardInlineButton(
                            "url", types.InlineButtonTypeUrl("https://url.invalid")
                        ),
                        types.KeyboardInlineButton(
                            "auth",
                            types.InlineButtonTypeUrlAuth(
                                "https://auth.invalid", button_id=1
                            ),
                        ),
                        types.KeyboardInlineButton(
                            "app", types.InlineButtonTypeWebView("https://app.invalid")
                        ),
                        types.KeyboardInlineButton(
                            "callback", types.InlineButtonTypeCallback(b"data")
                        ),
                    ]
                )
            ]
        )
        facts = facts_from_message(self.message(reply_markup=inline))
        self.assertTrue(facts.has_any_button)
        self.assertEqual(facts.link_button_count, 3)
        self.assertEqual(
            set(facts.domains), {"url.invalid", "auth.invalid", "app.invalid"}
        )
        self.assertEqual(
            set(facts.button_texts), {"url", "auth", "app", "callback"}
        )

        keyboard = types.ReplyKeyboardMarkup(
            rows=[
                types.KeyboardButtonRow(
                    buttons=[
                        types.KeyboardButton(
                            "web", types.ButtonTypeSimpleWebView("https://web.invalid")
                        ),
                        types.KeyboardButton("plain", types.ButtonTypeDefault()),
                    ]
                )
            ]
        )
        facts = facts_from_message(self.message(reply_markup=keyboard))
        self.assertEqual(facts.link_button_count, 1)
        self.assertEqual(facts.domains, ("web.invalid",))

    def test_link_button_types_cover_every_telethon_url_button(self) -> None:
        # A new Telegram layer must not add a URL-carrying button that screening ignores.
        url_button_types = {
            value
            for name, value in vars(types).items()
            if (name.startswith("InlineButtonType") or name.startswith("ButtonType"))
            and isinstance(value, type)
            and "url" in inspect.signature(value.__init__).parameters
        }
        self.assertTrue(url_button_types)
        self.assertEqual(url_button_types, set(LINK_BUTTON_TYPES))

    def test_webpage_preview_text_and_url_are_extracted(self) -> None:
        webpage = SimpleNamespace(
            url="https://t.me/+invite",
            site_name="Telegram",
            title="示例社区 高返70% 合约跟单",
            description="免费跟单，交易所返佣",
            author=None,
        )
        facts = facts_from_message(
            self.message(
                message="T.me/+invite",
                media=SimpleNamespace(webpage=webpage),
            )
        )
        self.assertIn("https://t.me/+invite", facts.urls)
        self.assertIn("t.me", facts.domains)
        self.assertIn("高返70%", facts.preview_text)
        self.assertIn("交易所返佣", facts.preview_text)

    def test_webpage_preview_text_urls_are_extracted_and_deduplicated(self) -> None:
        webpage = SimpleNamespace(
            url="https://t.me/channel/917",
            site_name="Telegram",
            title="合约社区",
            description=(
                "免费带单返佣 https://t.me/+rotatingInvite "
                "https://t.me/channel/917"
            ),
            author=None,
        )
        facts = facts_from_message(
            self.message(
                message="https://t.me/channel/917",
                media=SimpleNamespace(webpage=webpage),
            )
        )
        self.assertEqual(
            facts.preview_urls,
            (
                "https://t.me/+rotatingInvite",
                "https://t.me/channel/917",
            ),
        )
        self.assertEqual(facts.urls, facts.preview_urls)
        self.assertEqual(facts.domains, ("t.me",))

    def test_quoted_text_and_entities_are_extracted(self) -> None:
        quote = "TRX 服务 click"
        reply_to = SimpleNamespace(
            quote_text=quote,
            quote_entities=[
                types.MessageEntityTextUrl(
                    offset=7, length=5, url="https://bad.invalid"
                )
            ],
        )
        facts = facts_from_message(self.message(message="核心在此", reply_to=reply_to))
        self.assertEqual(facts.quote_text, quote)
        self.assertNotIn("https://bad.invalid", facts.urls)
        self.assertNotIn("bad.invalid", facts.domains)
        self.assertIn("https://bad.invalid", facts.quote_urls)
        self.assertIn("bad.invalid", facts.quote_domains)

    def test_rich_quote_text_and_links_are_extracted(self) -> None:
        reply_to = SimpleNamespace(
            quote_text=None,
            quote_entities=None,
            quote_rich=[
                types.TextConcat(
                    texts=[
                        types.TextPlain(text="TRX 服务 "),
                        types.TextBold(
                            text=types.TextUrl(
                                text=types.TextPlain(text="click"),
                                url="https://bad.invalid",
                                webpage_id=0,
                            )
                        ),
                        types.TextPlain(text=" https://t.me/+plain "),
                        types.TextButton(
                            text=types.TextPlain(text="open"),
                            type=types.InlineButtonTypeUrl(
                                url="https://button.invalid"
                            ),
                        ),
                    ]
                )
            ],
        )
        facts = facts_from_message(self.message(message="核心在此", reply_to=reply_to))
        self.assertEqual(facts.quote_text, "TRX 服务 click https://t.me/+plain open")
        self.assertEqual(
            set(facts.quote_urls),
            {
                "https://bad.invalid",
                "https://button.invalid",
                "https://t.me/+plain",
            },
        )
        self.assertIn("bad.invalid", facts.quote_domains)
        self.assertIn("button.invalid", facts.quote_domains)
        self.assertEqual(facts.urls, ())

    def test_rich_quote_is_added_to_plain_quote(self) -> None:
        reply_to = SimpleNamespace(
            quote_text="plain part",
            quote_entities=None,
            quote_rich=[types.TextPlain(text="rich part https://rich.invalid")],
        )
        facts = facts_from_message(self.message(reply_to=reply_to))
        self.assertEqual(facts.quote_text, "plain part\nrich part https://rich.invalid")
        self.assertIn("rich.invalid", facts.quote_domains)

    def test_identical_rich_quote_is_not_duplicated(self) -> None:
        reply_to = SimpleNamespace(
            quote_text="same text",
            quote_entities=None,
            quote_rich=[types.TextPlain(text="same text")],
        )
        facts = facts_from_message(self.message(reply_to=reply_to))
        self.assertEqual(facts.quote_text, "same text")

    def test_deeply_nested_rich_quote_is_screened_without_recursion(self) -> None:
        node = types.TextPlain(text="deep https://deep.invalid")
        for _ in range(5000):
            node = types.TextBold(text=node)
        reply_to = SimpleNamespace(quote_text=None, quote_entities=None, quote_rich=[node])
        facts = facts_from_message(self.message(reply_to=reply_to))
        self.assertEqual(facts.quote_text, "deep https://deep.invalid")
        self.assertIn("deep.invalid", facts.quote_domains)

    def test_unicode_denylist_domain_is_normalized(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "denylist.txt"
            path.write_text("例子.测试\n", encoding="utf-8")
            self.assertEqual(
                load_denylist(path), frozenset({"xn--fsqu00a.xn--0zwm56d"})
            )

    def test_configured_missing_denylist_fails_closed(self) -> None:
        with self.assertRaises(ConfigurationError):
            load_denylist(Path("/definitely/missing/denylist.txt"))

    def test_invalid_denylist_domain_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "denylist.txt"
            path.write_text("not a domain\n", encoding="utf-8")
            with self.assertRaises(ConfigurationError):
                load_denylist(path)

    def test_runtime_heartbeat_is_replaced_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "heartbeat"
            write_runtime_heartbeat(path, 100)
            write_runtime_heartbeat(path, 200)
            self.assertEqual(path.read_text(encoding="ascii"), "200")
            self.assertFalse((Path(directory) / ".heartbeat.tmp").exists())

    def test_reply_target_and_message_timestamp_are_extracted(self) -> None:
        date = datetime(2026, 6, 30, tzinfo=timezone.utc)
        message = self.message(reply_to=SimpleNamespace(reply_to_msg_id=42), date=date)
        self.assertEqual(reply_to_message_id(message), 42)
        self.assertEqual(message_timestamp(message, fallback=1), int(date.timestamp()))

    def test_formatting_spans_use_telegram_utf16_offsets(self) -> None:
        text = "🔐 Verification required"
        entities = formatting_entities_from_spans(
            text, (TextStyleSpan(offset=2, length=12),)
        )
        self.assertEqual(len(entities), 1)
        self.assertIsInstance(entities[0], types.MessageEntityBold)
        self.assertEqual(entities[0].offset, 3)
        self.assertEqual(entities[0].length, 12)

    def test_input_peer_is_rebuilt_from_resolved_sender(self) -> None:
        peer = input_peer_from_sender(SimpleNamespace(id=123, access_hash=456))
        self.assertIsInstance(peer, types.InputPeerUser)
        self.assertEqual((peer.user_id, peer.access_hash), (123, 456))
        self.assertIsNone(input_peer_from_sender(SimpleNamespace(id=123)))


class OperatorCommandTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = StateStore(Path(self.temp.name) / "state.sqlite3")
        self.protector = IdentifierProtector(b"k" * 32)
        self.service = GatekeeperService(self.store, self.protector)
        self.controls = OperatorControls(
            SimpleNamespace(
                get_entity=AsyncMock(
                    return_value=SimpleNamespace(
                        first_name="Example\n/gatekeeper allow",
                        last_name="Sender\u202e",
                        username="example_sender",
                    )
                )
            ),
            self.store,
            self.service,
            SimpleNamespace(allow=AsyncMock()),
            enabled=True,
        )
        self.controls.self_user_id = 1000
        self.controls.schedule_artifact_deletion = Mock()
        self.adapter = TelegramAdapter.__new__(TelegramAdapter)
        self.adapter.store = self.store
        self.adapter.service = self.service
        self.adapter._maintenance_tasks = set()
        self.adapter._sender_cleanup_tasks = {}
        self.adapter.operator_controls = self.controls

    def tearDown(self) -> None:
        self.store.close()
        self.temp.cleanup()

    @staticmethod
    def event(
        text: str,
        *,
        chat_id: int = 1000,
        outgoing: bool = True,
        reply_to: int | None = None,
        responses: list[object] | None = None,
    ) -> SimpleNamespace:
        reply_header = (
            SimpleNamespace(reply_to_msg_id=reply_to) if reply_to is not None else None
        )
        respond = AsyncMock(
            side_effect=responses
            if responses is not None
            else [SimpleNamespace(id=9000)] * 10
        )
        return SimpleNamespace(
            is_private=True,
            chat_id=chat_id,
            raw_text=text,
            id=8000,
            message=SimpleNamespace(
                out=outgoing,
                fwd_from=None,
                reply_to=reply_header,
            ),
            respond=respond,
        )

    async def test_ping_works_only_in_saved_messages(self) -> None:
        saved = self.event("/gatekeeper ping")
        with self.assertLogs("gatekeeper.telegram", level="INFO") as logs:
            await self.controls.handle_message(saved)
        self.assertEqual(
            [record.getMessage() for record in logs.records],
            ["operator_command_handled:ping"],
        )
        self.assertIn("online", saved.respond.await_args.args[0])
        self.controls.schedule_artifact_deletion.assert_called_with(
            [8000, 9000]
        )

        another_chat = self.event("/gatekeeper ping", chat_id=2000)
        await self.controls.handle_message(another_chat)
        another_chat.respond.assert_not_awaited()

        incoming = self.event("/gatekeeper ping", outgoing=False)
        await self.controls.handle_message(incoming)
        incoming.respond.assert_not_awaited()

    async def test_disabled_operator_controls_ignore_saved_messages(self) -> None:
        self.controls.enabled = False
        event = self.event("/gatekeeper ping")

        await self.controls.handle_message(event)

        event.respond.assert_not_awaited()

    async def test_forget_cancels_sender_cleanup_and_operator_controls(self) -> None:
        sender_key = "a" * 64
        self.controls._case_controls[11] = OperatorCaseControl(
            sender_key, time.monotonic() + 60
        )
        waiting = asyncio.Event()
        self.adapter._track_sender_cleanup_task(sender_key, waiting.wait())
        task = next(iter(self.adapter._sender_cleanup_tasks[sender_key]))
        await asyncio.sleep(0)

        self.adapter._forget_sender_runtime_refs(sender_key)
        await asyncio.sleep(0)

        self.assertTrue(task.cancelled())
        self.assertNotIn(11, self.controls._case_controls)
        self.assertNotIn(sender_key, self.adapter._sender_cleanup_tasks)

    async def test_forwarded_command_is_ignored(self) -> None:
        event = self.event("/gatekeeper ping")
        event.message.fwd_from = SimpleNamespace(from_id=1000)

        await self.controls.handle_message(event)

        event.respond.assert_not_awaited()

    async def test_operator_artifacts_are_deleted_after_control_ttl(self) -> None:
        self.controls.client.delete_messages = AsyncMock()
        self.controls.schedule_artifact_deletion = (
            OperatorControls.schedule_artifact_deletion.__get__(self.controls)
        )
        with patch("tg_pm_gatekeeper.telegram_adapter.time.time", return_value=100):
            self.controls.schedule_artifact_deletion([10, 11, 12])
        self.assertEqual(self.store.due_operator_artifacts(999), [])
        self.assertTrue(await self.controls.delete_due_artifacts(1000))
        self.controls.client.delete_messages.assert_awaited_once_with(
            "me", [10, 11, 12], revoke=True
        )
        self.assertEqual(self.store.due_operator_artifacts(1000), [])

    async def test_operator_artifact_deletion_failure_is_persisted_for_retry(
        self,
    ) -> None:
        self.controls.client.delete_messages = AsyncMock(
            side_effect=RuntimeError("synthetic deletion failure")
        )
        self.store.schedule_operator_artifacts([10, 11], 1000)

        self.assertTrue(await self.controls.delete_due_artifacts(1000))

        self.assertEqual(self.store.due_operator_artifacts(1029), [])
        self.assertEqual(self.store.due_operator_artifacts(1030), [(10, 1), (11, 1)])
        self.assertEqual(
            self.store.statistics(now=1030)["operator_cleanup_retrying"], 2
        )

    async def test_startup_reconciles_only_recognized_operator_artifacts(self) -> None:
        now = int(time.time())
        recognized = SimpleNamespace(
            id=10,
            out=True,
            fwd_from=None,
            message=(
                "Gatekeeper Active Case\n\n"
                "Sender: Synthetic Sender\n"
                "State: Suppressed\n"
                "Reason: Synthetic Rule\n"
                "Updated: 10 minutes ago\n\n"
                "Reply to this message with /gatekeeper allow\n"
                "This control is single-use and expires in 15 minutes."
            ),
            date=datetime.fromtimestamp(now - 1000, timezone.utc),
        )
        command = SimpleNamespace(
            id=11,
            out=True,
            fwd_from=None,
            message="/gatekeeper cases",
            date=datetime.fromtimestamp(now - 10, timezone.utc),
        )
        unrelated = SimpleNamespace(
            id=12,
            out=True,
            fwd_from=None,
            message="Personal note about Gatekeeper architecture",
            date=datetime.fromtimestamp(now - 1000, timezone.utc),
        )
        forwarded = SimpleNamespace(
            id=13,
            out=True,
            fwd_from=SimpleNamespace(from_id=2000),
            message="/gatekeeper cases",
            date=datetime.fromtimestamp(now - 1000, timezone.utc),
        )
        self.controls.client.get_messages = AsyncMock(
            side_effect=[
                [command, forwarded],
                [recognized, unrelated],
                [],
            ]
        )

        with patch("tg_pm_gatekeeper.telegram_adapter.time.time", return_value=now):
            await self.controls.reconcile_artifacts()

        self.assertEqual(self.store.due_operator_artifacts(now), [(10, 0)])
        self.assertEqual(self.store.next_operator_artifact_delete_at(), now)
        rows = self.store._connection.execute(
            "SELECT message_id,delete_at FROM operator_artifacts ORDER BY message_id"
        ).fetchall()
        self.assertEqual(
            [(int(row["message_id"]), int(row["delete_at"])) for row in rows],
            [(10, now), (11, now + 890)],
        )
        database_files = Path(self.temp.name).glob("state.sqlite3*")
        persisted = b"".join(path.read_bytes() for path in database_files)
        self.assertNotIn(b"Synthetic Sender", persisted)
        self.assertNotIn(b"Personal note", persisted)

    def test_operator_reason_marks_legacy_critical_rule(self) -> None:
        self.assertEqual(
            OperatorControls._reason_label("critical_rule"), "Legacy Critical Rule Match"
        )
        self.assertEqual(
            OperatorControls._reason_label("challenge_timeout"), "Challenge Timeout"
        )

    async def test_cases_create_reply_bound_controls_without_evidence(self) -> None:
        sender_key = self.protector.sender_key(123456789)
        reference = self.protector.seal_restriction_reference(123456789, -987654321)
        self.store.suppress(
            sender_key,
            "permanent_suppression",
            until=None,
            restriction_reference=reference,
        )
        event = self.event(
            "/gatekeeper cases",
            responses=[SimpleNamespace(id=10), SimpleNamespace(id=11)],
        )

        await self.controls.handle_message(event)

        self.assertEqual(event.respond.await_count, 2)
        card = event.respond.await_args_list[1].args[0]
        self.assertIn("Example /gatekeeper allow Sender (@example_sender)", card)
        self.assertNotIn("\n/gatekeeper allow", card)
        self.assertNotIn("\u202e", card)
        self.assertIn("Reason: Permanent Suppression", card)
        self.assertIn("Reply to this message with /gatekeeper allow", card)
        self.assertNotIn(sender_key, card)
        self.assertEqual(
            self.controls._case_controls[11].sender_key,
            sender_key,
        )

    async def test_allow_consumes_reply_control_and_reports_success(self) -> None:
        self.controls._case_controls[11] = OperatorCaseControl(
            "sender",
            time.monotonic() + 60,
        )
        self.controls.restriction_actions.allow.return_value = (
            RestrictionReleaseResult.ALLOWED
        )
        event = self.event("/gatekeeper allow", reply_to=11)

        await self.controls.handle_message(event)

        self.controls.restriction_actions.allow.assert_awaited_once_with("sender")
        self.assertNotIn(11, self.controls._case_controls)
        self.assertIn("Restriction removed", event.respond.await_args.args[0])

    async def test_allow_rejects_expired_or_unrelated_reply(self) -> None:
        self.controls._case_controls[11] = OperatorCaseControl(
            "sender",
            time.monotonic() - 1,
        )
        event = self.event("/gatekeeper allow", reply_to=11)

        await self.controls.handle_message(event)

        self.controls.restriction_actions.allow.assert_not_awaited()
        self.assertIn("current case", event.respond.await_args.args[0])

    async def test_redelivered_command_is_processed_once(self) -> None:
        command = self.event("/gatekeeper ping")
        command.id = 12

        with self.assertLogs("gatekeeper.telegram", level="INFO") as logs:
            await self.controls.handle_message(command)
            await self.controls.handle_message(command)

        self.assertEqual(
            [record.getMessage() for record in logs.records],
            [
                "operator_command_handled:ping",
                "operator_command_duplicate",
            ],
        )
        command.respond.assert_awaited_once()


class FakeHistoryClient:
    def __init__(self, messages) -> None:
        self.messages = messages

    async def iter_messages(self, *args, **kwargs):
        # Mirrors Telethon: in private chats from_user is applied locally against
        # sender_id, which is None for an outgoing message without from_id.
        from_user = kwargs.get("from_user")
        for message in self.messages[: kwargs.get("limit")]:
            if from_user is None or getattr(message, "sender_id", None) == 1000:
                yield message


class PartialArchiveClient:
    def __init__(
        self,
        *,
        fail_first_mute: bool = True,
        folder_id: int = 0,
        silent: bool = False,
        mute_until=None,
    ) -> None:
        self.requests: list[object] = []
        self.fail_first_mute = fail_first_mute
        self.failed_mute = False
        self.folder_id = folder_id
        self.silent = silent
        self.mute_until = mute_until

    async def __call__(self, request):
        self.requests.append(request)
        if isinstance(request, functions.messages.GetPeerDialogsRequest):
            return SimpleNamespace(
                dialogs=[
                    SimpleNamespace(
                        folder_id=self.folder_id,
                        notify_settings=SimpleNamespace(
                            silent=self.silent, mute_until=self.mute_until
                        ),
                    )
                ]
            )
        if (
            isinstance(request, functions.account.UpdateNotifySettingsRequest)
            and self.fail_first_mute
            and not self.failed_mute
        ):
            self.failed_mute = True
            raise RuntimeError("mute failed")


class FakeSnapshotStore:
    def __init__(self) -> None:
        self.snapshot = None

    def dialog_snapshot(self, sender_key: str):
        return self.snapshot

    def save_dialog_snapshot(self, sender_key: str, snapshot) -> None:
        self.snapshot = snapshot

    def clear_dialog_snapshot(self, sender_key: str) -> None:
        self.snapshot = None


class TelegramActionTests(unittest.IsolatedAsyncioTestCase):
    async def test_partial_archive_failure_is_compensated(self) -> None:
        client = PartialArchiveClient()
        adapter = SimpleNamespace(
            client=client,
            settings=SimpleNamespace(mute_days=30),
            store=FakeSnapshotStore(),
        )
        peer = types.InputPeerUser(user_id=123, access_hash=456)
        actions = TelegramActions(adapter, peer, "sender")
        self.assertFalse(await actions.archive_and_mute())
        folder_requests = [
            request
            for request in client.requests
            if isinstance(request, functions.folders.EditPeerFoldersRequest)
        ]
        self.assertEqual(
            [request.folder_peers[0].folder_id for request in folder_requests],
            [1, 0],
        )

    async def test_restore_reinstates_original_dialog_settings(self) -> None:
        original_mute = datetime(2026, 8, 1, tzinfo=timezone.utc)
        client = PartialArchiveClient(
            fail_first_mute=False,
            folder_id=0,
            silent=True,
            mute_until=original_mute,
        )
        store = FakeSnapshotStore()
        adapter = SimpleNamespace(
            client=client,
            settings=SimpleNamespace(mute_days=30),
            store=store,
        )
        peer = types.InputPeerUser(user_id=123, access_hash=456)
        actions = TelegramActions(adapter, peer, "sender")
        self.assertTrue(await actions.archive_and_mute())
        self.assertTrue(await actions.restore_from_pending())
        folder_requests = [
            request
            for request in client.requests
            if isinstance(request, functions.folders.EditPeerFoldersRequest)
        ]
        self.assertEqual(
            [request.folder_peers[0].folder_id for request in folder_requests],
            [1, 0],
        )
        notify_requests = [
            request
            for request in client.requests
            if isinstance(request, functions.account.UpdateNotifySettingsRequest)
        ]
        restored = notify_requests[-1].settings
        self.assertTrue(restored.silent)
        self.assertEqual(restored.mute_until, original_mute)
        self.assertIsNone(store.snapshot)


class TelegramActionDeletionTests(unittest.IsolatedAsyncioTestCase):
    async def test_delete_messages_uses_one_revoked_batch(self) -> None:
        client = SimpleNamespace(delete_messages=AsyncMock())
        adapter = SimpleNamespace(client=client)
        peer = types.InputPeerUser(user_id=123, access_hash=456)
        actions = TelegramActions(adapter, peer, "sender")

        self.assertTrue(await actions.delete_messages((10, 11, 12)))

        client.delete_messages.assert_awaited_once_with(peer, [10, 11, 12], revoke=True)

    async def test_delayed_verification_cleanup_deletes_full_batch_and_audits(
        self,
    ) -> None:
        store = temporary_store(self)
        client = SimpleNamespace(delete_messages=AsyncMock())
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.client = client
        adapter.store = store
        peer = types.InputPeerUser(user_id=123, access_hash=456)

        await adapter._verification_message_deletion_worker(
            peer, "sender", (10, 11, 12, 13, 14), 0
        )

        client.delete_messages.assert_awaited_once_with(
            peer, [10, 11, 12, 13, 14], revoke=True
        )
        row = store._connection.execute(
            "SELECT outcome FROM audit WHERE sender_key='sender' "
            "AND rule_code='CHALLENGE_CLEANUP' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(row["outcome"], "messages_deleted")

    async def test_delayed_verification_cleanup_records_failure(self) -> None:
        store = temporary_store(self)
        client = SimpleNamespace(
            delete_messages=AsyncMock(side_effect=RuntimeError("delete failed"))
        )
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.client = client
        adapter.store = store
        peer = types.InputPeerUser(user_id=123, access_hash=456)

        await adapter._verification_message_deletion_worker(
            peer, "sender", (10, 11), 0
        )

        row = store._connection.execute(
            "SELECT outcome FROM audit WHERE sender_key='sender' "
            "AND rule_code='CHALLENGE_CLEANUP' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(row["outcome"], "action_failed")

    async def test_delete_dialog_revokes_history_and_clears_snapshot(self) -> None:
        store = temporary_store(self)
        store.save_dialog_snapshot(
            "sender", DialogSnapshot(folder_id=0, silent=False, mute_until=None)
        )
        client = SimpleNamespace(delete_dialog=AsyncMock())
        adapter = SimpleNamespace(client=client, store=store)
        peer = types.InputPeerUser(user_id=123, access_hash=456)
        actions = TelegramActions(adapter, peer, "sender")

        self.assertTrue(await actions.delete_dialog())

        client.delete_dialog.assert_awaited_once_with(peer, revoke=True)
        self.assertIsNone(store.dialog_snapshot("sender"))

    async def test_delayed_dialog_worker_deletes_the_dialog_once(self) -> None:
        store = temporary_store(self)
        client = SimpleNamespace(delete_dialog=AsyncMock())
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.client = client
        adapter.store = store
        protector = IdentifierProtector(b"k" * 32)
        adapter.service = GatekeeperService(store, protector)
        peer = types.InputPeerUser(user_id=123, access_hash=456)
        reference = protector.seal_review_reference(123, 456, 1)
        restriction_reference = protector.seal_restriction_reference(123, 456)
        state = store.suppress(
            "sender",
            "permanent_suppression",
            until=None,
            reference=reference,
            restriction_reference=restriction_reference,
        )
        action_id = store.schedule_action(
            "sender",
            reason="permanent_suppression",
            reference=reference,
            execute_at=0,
            expected_revision=state.revision,
        )
        store.set_mode("protect")

        await adapter._dialog_deletion_worker(action_id, 0)

        client.delete_dialog.assert_awaited_once_with(peer, revoke=True)
        retained = store.sender("sender")
        self.assertIsNone(retained.challenge_action_reference)
        self.assertEqual(retained.restriction_reference, restriction_reference)

    async def test_expired_temporary_action_never_deletes_dialog(self) -> None:
        store = temporary_store(self)
        protector = IdentifierProtector(b"k" * 32)
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.client = SimpleNamespace(delete_dialog=AsyncMock())
        adapter.store = store
        adapter.service = GatekeeperService(store, protector)
        reference = protector.seal_review_reference(123, 456, 1)
        state = store.suppress(
            "sender", "challenge_timeout", until=int(time.time()) - 1,
            reference=reference,
        )
        action_id = store.schedule_action(
            "sender", reason="challenge_timeout", reference=reference,
            execute_at=0, expected_revision=state.revision,
        )
        store.set_mode("protect")

        await adapter._dialog_deletion_worker(action_id, 0)

        adapter.client.delete_dialog.assert_not_awaited()
        self.assertEqual(store.statistics()["pending_actions"], 1)

    async def test_temporary_release_waits_for_running_dialog_deletion(self) -> None:
        store = temporary_store(self)
        started = asyncio.Event()
        finish = asyncio.Event()

        async def delete_dialog(_peer, *, revoke):
            started.set()
            await finish.wait()

        protector = IdentifierProtector(b"k" * 32)
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.client = SimpleNamespace(delete_dialog=AsyncMock(side_effect=delete_dialog))
        adapter.store = store
        adapter.service = GatekeeperService(store, protector)
        reference = protector.seal_review_reference(123, 456, 1)
        now = int(time.time())
        state = store.suppress(
            "sender", "challenge_timeout", until=now + 30,
            reference=reference,
        )
        action_id = store.schedule_action(
            "sender", reason="challenge_timeout", reference=reference,
            execute_at=0, expected_revision=state.revision,
        )
        store.set_mode("protect")
        worker = asyncio.create_task(adapter._dialog_deletion_worker(action_id, 0))
        await started.wait()

        async def release():
            async with adapter.service.sender_lock("sender"):
                return store.prune(
                    30, now=now + 60, lifecycle_sender_keys=["sender"]
                )

        releasing = asyncio.create_task(release())
        await asyncio.sleep(0)
        self.assertFalse(releasing.done())
        finish.set()
        await worker
        self.assertEqual((await releasing)["temporary_released"], 1)
        self.assertEqual(store.sender("sender").status, "unknown")

    async def test_invalid_persistent_reference_enters_exception_queue(self) -> None:
        store = temporary_store(self)
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.client = SimpleNamespace(delete_dialog=AsyncMock())
        adapter.store = store
        adapter.service = GatekeeperService(
            store, IdentifierProtector(b"k" * 32)
        )
        state = store.suppress(
            "sender", "permanent_suppression", until=None, reference=b"invalid"
        )
        action_id = store.schedule_action(
            "sender",
            reason="permanent_suppression",
            reference=b"invalid",
            execute_at=0,
            expected_revision=state.revision,
        )
        store.set_mode("protect")

        await adapter._dialog_deletion_worker(action_id, 0)

        self.assertEqual(store.statistics()["action_failures"], 1)
        self.assertEqual(store.statistics()["pending_reviews"], 1)
        adapter.client.delete_dialog.assert_not_awaited()


class TelegramHistoryTests(unittest.IsolatedAsyncioTestCase):
    async def test_history_lookup_failure_continues_as_untrusted(self) -> None:
        store = temporary_store(self)
        protector = IdentifierProtector(b"k" * 32)
        service = SimpleNamespace(
            protector=protector,
            handle=AsyncMock(return_value="challenged"),
        )
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.store = store
        adapter.service = service
        adapter.settings = SimpleNamespace(test_sender_id=None)
        adapter._has_prior_outgoing = AsyncMock(
            side_effect=RuntimeError("telegram lookup failed")
        )
        sender = SimpleNamespace(
            id=123,
            access_hash=456,
            bot=False,
            contact=False,
        )
        event = SimpleNamespace(
            is_private=True,
            message=types.Message(
                id=1,
                peer_id=types.PeerUser(123),
                date=datetime.fromtimestamp(100, timezone.utc),
                message="hello",
            ),
            input_chat=types.InputPeerUser(123, 456),
            get_sender=AsyncMock(return_value=sender),
        )

        await adapter._on_message(event)

        service.handle.assert_awaited_once()
        incoming = service.handle.await_args.args[0]
        self.assertFalse(incoming.has_trusted_history)
        self.assertEqual(store.statistics()["audit_records"], 1)

    async def test_automated_outgoing_message_does_not_create_trust(self) -> None:
        store = temporary_store(self)
        protector = IdentifierProtector(b"k" * 32)
        service = GatekeeperService(store, protector)
        sender_key = protector.sender_key(123)
        store.record_automated_message(sender_key, 10, 100)
        outgoing = SimpleNamespace(
            id=10,
            out=True,
            message="Verification passed. This conversation has been restored.",
            date=datetime.fromtimestamp(101, timezone.utc),
        )
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.store = store
        adapter.service = service
        adapter.client = FakeHistoryClient([outgoing])
        trusted = await adapter._has_prior_outgoing(
            "peer", 11, sender_key, since=100
        )
        self.assertFalse(trusted)

    async def test_manual_outgoing_message_promotes_trust(self) -> None:
        store = temporary_store(self)
        protector = IdentifierProtector(b"k" * 32)
        service = GatekeeperService(store, protector)
        sender_key = protector.sender_key(123)
        outgoing = SimpleNamespace(
            id=12,
            out=True,
            message="Thanks, I will reply shortly.",
            date=datetime.fromtimestamp(100, timezone.utc),
        )
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.store = store
        adapter.service = service
        adapter.client = FakeHistoryClient([outgoing])
        trusted = await adapter._has_prior_outgoing(
            "peer", 13, sender_key, since=100
        )
        self.assertTrue(trusted)

    def history_adapter(self, messages):
        store = temporary_store(self)
        protector = IdentifierProtector(b"k" * 32)
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.store = store
        adapter.service = GatekeeperService(store, protector)
        adapter.client = FakeHistoryClient(messages)
        return adapter, protector.sender_key(123)

    async def test_owner_initiated_chat_without_sender_id_is_trusted(self) -> None:
        outgoing = SimpleNamespace(
            id=12,
            out=True,
            sender_id=None,
            message="Hi, this is the owner.",
            date=datetime.fromtimestamp(100, timezone.utc),
        )
        reply = SimpleNamespace(
            id=13,
            out=False,
            sender_id=123,
            message="Hello",
            date=datetime.fromtimestamp(101, timezone.utc),
        )
        adapter, sender_key = self.history_adapter([reply, outgoing])
        self.assertTrue(
            await adapter._has_prior_outgoing("peer", reply.id, sender_key)
        )

    async def test_owner_message_behind_many_replies_is_trusted(self) -> None:
        replies = [
            SimpleNamespace(
                id=200 - index,
                out=False,
                sender_id=123,
                message="Hello",
                date=datetime.fromtimestamp(101, timezone.utc),
            )
            for index in range(50)
        ]
        outgoing = SimpleNamespace(
            id=12,
            out=True,
            sender_id=None,
            message="Hi, this is the owner.",
            date=datetime.fromtimestamp(100, timezone.utc),
        )
        adapter, sender_key = self.history_adapter([*replies, outgoing])
        self.assertTrue(
            await adapter._has_prior_outgoing("peer", replies[0].id, sender_key)
        )

    async def test_incoming_only_history_is_not_trusted(self) -> None:
        earlier = SimpleNamespace(
            id=12,
            out=False,
            sender_id=123,
            message="Buy now",
            date=datetime.fromtimestamp(100, timezone.utc),
        )
        latest = SimpleNamespace(
            id=13,
            out=False,
            sender_id=123,
            message="Buy now",
            date=datetime.fromtimestamp(101, timezone.utc),
        )
        adapter, sender_key = self.history_adapter([latest, earlier])
        self.assertFalse(
            await adapter._has_prior_outgoing("peer", latest.id, sender_key)
        )

    async def test_missing_peer_never_searches_all_chats(self) -> None:
        adapter, sender_key = self.history_adapter([])
        adapter.client = SimpleNamespace(iter_messages=Mock())
        with self.assertRaises(ValueError):
            await adapter._has_prior_outgoing(None, 13, sender_key)
        adapter.client.iter_messages.assert_not_called()

    def lookup_adapter(self, sender_state: dict | None = None):
        store = temporary_store(self)
        protector = IdentifierProtector(b"k" * 32)
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.store = SimpleNamespace(
            sender=Mock(return_value=SimpleNamespace(**sender_state)),
            audit=store.audit,
        )
        adapter.service = SimpleNamespace(
            protector=protector, handle=AsyncMock(return_value="allowed")
        )
        adapter.settings = SimpleNamespace(test_sender_id=None)
        adapter._has_prior_outgoing = AsyncMock(return_value=True)
        sender = SimpleNamespace(id=123, access_hash=456, bot=False, contact=False)
        event = SimpleNamespace(
            is_private=True,
            message=types.Message(
                id=1,
                peer_id=types.PeerUser(123),
                date=datetime.fromtimestamp(100, timezone.utc),
                message="hello",
            ),
            input_chat=None,
            get_sender=AsyncMock(return_value=sender),
        )
        return adapter, event

    async def test_lookup_uses_sender_peer_when_input_chat_is_uncached(self) -> None:
        adapter, event = self.lookup_adapter(
            {"status": SenderStatus.UNKNOWN, "suppressed_until": None, "updated_at": 1}
        )
        await adapter._on_message(event)
        self.assertEqual(
            adapter._has_prior_outgoing.await_args.args[0],
            types.InputPeerUser(123, 456),
        )
        self.assertTrue(adapter.service.handle.await_args.args[0].has_trusted_history)

    async def test_contact_after_restriction_releases_every_restricted_state(
        self,
    ) -> None:
        for status, suppressed_until in (
            (SenderStatus.CHALLENGED, None),
            (SenderStatus.QUARANTINED, None),
            (SenderStatus.SUPPRESSED, 4_000_000_000),
            (SenderStatus.SUPPRESSED, None),
            (SenderStatus.SUPPRESSED, 1),
        ):
            adapter, event = self.lookup_adapter(
                {"status": status, "suppressed_until": suppressed_until, "updated_at": 7}
            )
            adapter._restriction_actions = SimpleNamespace(
                release_after_owner_contact=AsyncMock(return_value=True)
            )
            await adapter._on_message(event)
            self.assertEqual(
                adapter._has_prior_outgoing.await_args.kwargs["since"], 7
            )
            adapter._restriction_actions.release_after_owner_contact.assert_awaited_once()
            incoming = adapter.service.handle.await_args.args[0]
            self.assertFalse(incoming.has_trusted_history)

    async def test_no_contact_leaves_restriction_in_place(self) -> None:
        adapter, event = self.lookup_adapter(
            {"status": SenderStatus.SUPPRESSED, "suppressed_until": None, "updated_at": 7}
        )
        adapter._has_prior_outgoing = AsyncMock(return_value=False)
        adapter._restriction_actions = SimpleNamespace(
            release_after_owner_contact=AsyncMock()
        )
        await adapter._on_message(event)
        adapter._restriction_actions.release_after_owner_contact.assert_not_awaited()

    async def test_message_before_restriction_cannot_release(self) -> None:
        outgoing = SimpleNamespace(
            id=12,
            out=True,
            message="Earlier conversation.",
            date=datetime.fromtimestamp(100, timezone.utc),
        )
        adapter, sender_key = self.history_adapter([outgoing])
        self.assertFalse(
            await adapter._has_prior_outgoing("peer", 13, sender_key, since=101)
        )

    async def timeout_adapter(self, *, contacted: bool):
        adapter, _ = self.lookup_adapter(
            {
                "status": SenderStatus.CHALLENGED,
                "suppressed_until": None,
                "updated_at": 7,
                "challenge_expires_at": 1,
            }
        )
        adapter._timeout_tasks = {}
        adapter.service.test_sender_key = None
        adapter.service.expire_challenge = AsyncMock(return_value=True)
        adapter._has_prior_outgoing = AsyncMock(return_value=contacted)
        adapter._restriction_actions = SimpleNamespace(
            release_after_owner_contact=AsyncMock(return_value=True)
        )
        await adapter._timeout_worker("key", 1, 0, 0, "peer")
        return adapter

    async def test_owner_contact_stops_challenge_timeout(self) -> None:
        adapter = await self.timeout_adapter(contacted=True)
        adapter._restriction_actions.release_after_owner_contact.assert_awaited_once()
        adapter.service.expire_challenge.assert_not_awaited()

    async def test_timeout_proceeds_without_owner_contact(self) -> None:
        adapter = await self.timeout_adapter(contacted=False)
        adapter.service.expire_challenge.assert_awaited_once()


class RestrictionReleaseTests(unittest.IsolatedAsyncioTestCase):
    def release_actions(self, *, restore: bool):
        store = temporary_store(self)
        protector = IdentifierProtector(b"k" * 32)
        service = GatekeeperService(store, protector)
        sender_key = protector.sender_key(123)
        store.suppress(
            sender_key,
            "challenge_timeout",
            until=None,
            reference=protector.seal_review_reference(123, 456, 1),
            now=100,
        )
        client = SimpleNamespace(delete_messages=AsyncMock())
        cancel_timeout = Mock()
        actions = RestrictionActions(
            store, service, client, cancel_timeout=cancel_timeout
        )
        actions.restore_dialog = AsyncMock(return_value=restore)
        return actions, store, sender_key, cancel_timeout

    async def test_release_allows_sender(self) -> None:
        actions, store, sender_key, cancel_timeout = self.release_actions(restore=True)
        self.assertTrue(await actions.release_after_owner_contact("peer", sender_key))
        self.assertEqual(store.sender(sender_key).status, SenderStatus.ALLOWED)
        cancel_timeout.assert_called_once_with(sender_key)

    async def test_failed_restore_keeps_restriction(self) -> None:
        actions, store, sender_key, _ = self.release_actions(restore=False)
        self.assertFalse(await actions.release_after_owner_contact("peer", sender_key))
        self.assertEqual(store.sender(sender_key).status, SenderStatus.SUPPRESSED)


class TelegramRunTests(unittest.IsolatedAsyncioTestCase):
    def make_adapter(self, *, operator_controls: bool = False) -> TelegramAdapter:
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.client = SimpleNamespace(
            connect=AsyncMock(),
            is_user_authorized=AsyncMock(return_value=True),
            get_me=AsyncMock(return_value=SimpleNamespace(id=1000)),
            get_messages=AsyncMock(return_value=[]),
            add_event_handler=Mock(),
            run_until_disconnected=AsyncMock(),
            disconnect=AsyncMock(),
        )
        adapter._recover_challenges = AsyncMock()
        adapter._recover_test_sender_cleanup = AsyncMock()
        adapter._recover_pending_actions = AsyncMock()
        adapter._dashboard_rpc = SimpleNamespace(start=AsyncMock(), stop=AsyncMock())
        adapter._timeout_tasks = {}
        adapter._maintenance_tasks = set()
        adapter._heartbeat_task = None
        adapter.settings = SimpleNamespace(
            telegram_operator_controls_enabled=operator_controls
        )
        adapter.operator_controls = OperatorControls(
            adapter.client, None, None, None, enabled=operator_controls
        )
        adapter.operator_controls.reconcile_artifacts = AsyncMock()
        adapter.operator_controls.artifact_cleanup_loop = AsyncMock()
        return adapter

    async def test_heartbeat_failure_terminates_runtime(self) -> None:
        adapter = self.make_adapter()

        async def wait_for_disconnect() -> None:
            await asyncio.Event().wait()

        adapter.client.run_until_disconnected.side_effect = wait_for_disconnect
        adapter._heartbeat_loop = AsyncMock(
            side_effect=RuntimeError("heartbeat write failed")
        )

        with self.assertRaisesRegex(RuntimeError, "heartbeat write failed"):
            await adapter.run()

        adapter._dashboard_rpc.stop.assert_awaited_once()
        adapter.client.disconnect.assert_awaited_once()

    async def test_normal_disconnect_cancels_and_awaits_heartbeat(self) -> None:
        adapter = self.make_adapter()

        async def wait_forever() -> None:
            await asyncio.Event().wait()

        adapter._heartbeat_loop = AsyncMock(side_effect=wait_forever)

        await adapter.run()

        self.assertTrue(adapter._heartbeat_task.done())
        adapter._dashboard_rpc.stop.assert_awaited_once()
        adapter.client.disconnect.assert_awaited_once()

    async def test_operator_handler_registration_is_opt_in(self) -> None:
        async def wait_forever() -> None:
            await asyncio.Event().wait()

        disabled = self.make_adapter()
        disabled._heartbeat_loop = AsyncMock(side_effect=wait_forever)
        await disabled.run()
        self.assertEqual(disabled.client.add_event_handler.call_count, 1)

        enabled = self.make_adapter(operator_controls=True)
        enabled._heartbeat_loop = AsyncMock(side_effect=wait_forever)
        await enabled.run()
        self.assertEqual(enabled.client.add_event_handler.call_count, 2)
        enabled.operator_controls.reconcile_artifacts.assert_awaited_once()


class UpdateStallDetectorTests(unittest.TestCase):
    def test_empty_queue_never_reports_stall(self) -> None:
        detector = UpdateStallDetector(300)
        for now in (0.0, 400.0, 10_000.0):
            self.assertIsNone(detector.observe(0, now))

    def test_persistent_backlog_reports_after_threshold(self) -> None:
        detector = UpdateStallDetector(300)
        self.assertIsNone(detector.observe(3, 1000.0))
        self.assertIsNone(detector.observe(7, 1299.0))
        self.assertEqual(detector.observe(9, 1300.0), 300.0)

    def test_drained_queue_resets_backlog_window(self) -> None:
        detector = UpdateStallDetector(300)
        self.assertIsNone(detector.observe(2, 0.0))
        self.assertIsNone(detector.observe(0, 200.0))
        self.assertIsNone(detector.observe(1, 250.0))
        self.assertIsNone(detector.observe(1, 500.0))
        self.assertEqual(detector.observe(1, 550.0), 300.0)

    def test_unknown_queue_size_never_reports_stall(self) -> None:
        detector = UpdateStallDetector(300)
        self.assertIsNone(detector.observe(-1, 0.0))
        self.assertIsNone(detector.observe(-1, 1000.0))


class UpdateLoopWatchdogTests(unittest.IsolatedAsyncioTestCase):
    def make_adapter(self, client: object) -> TelegramAdapter:
        adapter = TelegramAdapter.__new__(TelegramAdapter)
        adapter.client = client
        adapter._update_stall_detector = UpdateStallDetector(300)
        return adapter

    async def test_stalled_update_queue_terminates_heartbeat(self) -> None:
        queue: asyncio.Queue[object] = asyncio.Queue()
        queue.put_nowait(object())
        adapter = self.make_adapter(SimpleNamespace(_updates_queue=queue))

        adapter._check_update_loop(0.0)
        with self.assertLogs("gatekeeper.telegram", "CRITICAL") as logs:
            with self.assertRaises(UpdateLoopStalledError):
                adapter._check_update_loop(300.0)

        self.assertEqual(
            logs.records[0].getMessage(),
            "update_loop_stalled:queued_updates=1:stalled_seconds=300",
        )

    async def test_drained_update_queue_keeps_running(self) -> None:
        queue: asyncio.Queue[object] = asyncio.Queue()
        adapter = self.make_adapter(SimpleNamespace(_updates_queue=queue))

        for now in (0.0, 300.0, 600.0):
            adapter._check_update_loop(now)
        self.assertEqual(adapter._queued_update_count(), 0)

    async def test_telethon_client_exposes_update_queue(self) -> None:
        # The watchdog relies on this private attribute; fail loudly if a
        # Telethon upgrade removes it instead of silently disabling detection.
        from telethon import TelegramClient

        client = TelegramClient(StringSession(), 1, "0" * 32)
        adapter = self.make_adapter(client)

        self.assertIsInstance(client._updates_queue, asyncio.Queue)
        self.assertEqual(adapter._queued_update_count(), 0)

    async def test_missing_update_queue_is_ignored(self) -> None:
        adapter = self.make_adapter(SimpleNamespace())

        for now in (0.0, 300.0, 600.0):
            adapter._check_update_loop(now)
        self.assertEqual(adapter._queued_update_count(), -1)

    async def test_stall_during_heartbeat_fails_before_heartbeat_write(self) -> None:
        queue: asyncio.Queue[object] = asyncio.Queue()
        queue.put_nowait(object())
        adapter = self.make_adapter(SimpleNamespace(_updates_queue=queue))
        adapter.store = Mock()
        adapter._check_update_loop(0.0)

        with (
            patch("tg_pm_gatekeeper.telegram_adapter.time.monotonic", return_value=301.0),
            self.assertLogs("gatekeeper.telegram", "CRITICAL"),
            self.assertRaises(UpdateLoopStalledError),
        ):
            await adapter._heartbeat_loop()

        adapter.store.heartbeat.assert_not_called()


if __name__ == "__main__":
    unittest.main()
