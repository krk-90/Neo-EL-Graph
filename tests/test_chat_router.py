import unittest
from unittest.mock import patch

from agent.orchestrator.chat import handle_chat_message, plan_chat_message


class ChatRouterTests(unittest.TestCase):
    def test_routes_cve_queries_to_nvd(self):
        plan = plan_chat_message("Look up CVE-2024-12345")

        self.assertEqual(plan["route"], "nvd_lookup")
        self.assertEqual(plan["agents"], ["nvd_api_agent"])

    def test_routes_tls_requests_and_extracts_host(self):
        plan = plan_chat_message("Check the TLS certificate on api.example.com")

        self.assertEqual(plan["route"], "network_assessment")
        self.assertEqual(plan["target"], "api.example.com")
        self.assertIn("tls_security", plan["agents"])

    def test_extracts_requested_ports(self):
        plan = plan_chat_message(
            "Check ports 443, 8443 on api.example.com"
        )

        self.assertEqual(plan["ports"], [443, 8443])

    def test_routes_to_network_specialists_by_intent(self):
        examples = (
            ("Check DNS on api.example.com", "dns_intelligence"),
            ("Check ports on api.example.com", "port_service_analysis"),
            ("Ping api.example.com", "network_diagnostics"),
            ("Scan 192.0.2.0/24", "network_discovery"),
        )
        for message, expected_agent in examples:
            with self.subTest(message=message):
                plan = plan_chat_message(message)
                self.assertEqual(plan["route"], "network_assessment")
                self.assertIn(expected_agent, plan["agents"])

    def test_prompts_for_host_when_network_target_is_missing(self):
        plan = plan_chat_message("Check TLS certificate")

        self.assertTrue(plan["needs_input"])
        self.assertEqual(plan["route"], "network_assessment")

    def test_prompts_for_range_for_network_discovery(self):
        plan = plan_chat_message("Scan the network")

        self.assertTrue(plan["needs_input"])
        self.assertIn("network_discovery", plan["agents"])

    def test_follow_up_target_completes_pending_request(self):
        first_turn = plan_chat_message("Check TLS certificate")
        second_turn = plan_chat_message(
            "api.example.com",
            first_turn["context"],
        )

        self.assertEqual(second_turn["route"], "network_assessment")
        self.assertEqual(second_turn["request"], "Check TLS certificate")
        self.assertEqual(second_turn["target"], "api.example.com")
        self.assertNotIn("pending", second_turn["context"])

    def test_accepts_single_label_host_as_target_reply(self):
        first_turn = plan_chat_message("Check DNS")
        second_turn = plan_chat_message("server01", first_turn["context"])

        self.assertEqual(second_turn["target"], "server01")

    @patch("agent.orchestrator.chat.run_security_assessment")
    def test_pending_target_runs_original_assessment(self, run_assessment):
        run_assessment.return_value = {
            "target": "api.example.com",
            "assessment": {
                "summary": "TLS check complete.",
                "findings": [],
            },
            "authorized_targets": ["example.com"],
        }
        first_turn = plan_chat_message("Check TLS certificate")

        reply = handle_chat_message(
            "api.example.com",
            ["example.com"],
            first_turn["context"],
        )

        self.assertEqual(run_assessment.call_args.kwargs["request"], "Check TLS certificate")
        self.assertEqual(run_assessment.call_args.kwargs["target"], "api.example.com")
        self.assertEqual(reply["reply"], "TLS check complete.")

    def test_reuses_last_target_for_related_network_request(self):
        first_turn = plan_chat_message("Check DNS on api.example.com")
        second_turn = plan_chat_message("Also check TLS", first_turn["context"])

        self.assertEqual(second_turn["route"], "network_assessment")
        self.assertEqual(second_turn["target"], "api.example.com")
        self.assertIn("tls_security", second_turn["agents"])

    def test_answers_follow_up_from_latest_report_context(self):
        plan = plan_chat_message(
            "What does this finding mean?",
            {
                "last_report": {
                    "route": "network_assessment",
                    "summary": "One TLS finding.",
                    "findings": [
                        {"title": "MEDIUM finding", "detail": "Certificate expires soon."}
                    ],
                }
            },
        )

        self.assertEqual(plan["route"], "follow_up")
        self.assertIn("Certificate expires soon.", plan["reply"])

    def test_clarifies_unrecognized_messages(self):
        plan = plan_chat_message("Hello there")

        self.assertEqual(plan["route"], "clarification")


if __name__ == "__main__":
    unittest.main()
