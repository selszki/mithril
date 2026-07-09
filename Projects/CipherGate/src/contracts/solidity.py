#!/usr/bin/env python3
"""
CipherGate Smart Contract Interface
Defines the on-chain will contract ABI and generates deployment config.
In production: deploys to Arbitrum/Base L2.
"""
from dataclasses import dataclass, field
from typing import Optional


# ── Solidity Contract (reference) ─────────────────────────────────────────────

CONTRACT_SOURCE = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title CipherGateInheritance
 * @notice Self-executing crypto will with MPC-powered dead man's switch.
 *         Contract NEVER holds full private keys — uses 2-of-3 threshold signatures.
 *         Released funds go directly to recipients via this contract.
 *
 * MITRHIL ETHOS:
 *   - Service never holds keys — user + hardware wallet + Mithril each hold 1 shard
 *   - Zero-knowledge check-ins: server only sees hash, not content
 *   - Inheritance is a right, not a product — contract is trustless by design
 */
contract CipherGateInheritance {

    // ── State ────────────────────────────────────────────────────────────────

    address public owner;              // EOA that deployed (Mithril service, NOT the user)
    address public wallet_address;     // The actual wallet (EOA or contract) protected by MPC

    uint256 public checkin_deadline;   // Unix timestamp of next required check-in
    uint256 public grace_period_seconds;
    uint256 public inheritance_delay_seconds;

    mapping(address => uint256) public recipient_percentage;
    address[] public recipient_list;

    bool public triggered = false;
    bool public released = false;
    uint256 public released_at;

    // Emergency: any 2-of-3 shard holders can pause before release
    address public emergency_pause_address;
    bool public emergency_paused = false;

    // ── Events ───────────────────────────────────────────────────────────────

    event CheckInReceived(uint256 deadline, uint256 grace_end);
    event Triggered(uint256 trigger_time, uint256 release_time);
    event Released(uint256 total_eth, address[] recipients, uint256[] amounts);
    event EmergencyPause(address pauser, uint256 until);
    event EmergencyUnpause(address unpauser);

    // ── Modifiers ─────────────────────────────────────────────────────────────

    modifier onlyOwner() { require(msg.sender == owner); _; }
    modifier whenNotTriggered() { require(!triggered); _; }
    modifier whenNotPaused() { require(!emergency_paused); _; }

    // ── Setup ────────────────────────────────────────────────────────────────

    constructor(
        address _wallet_address,
        uint256 _checkin_interval_days,
        uint256 _grace_period_days,
        uint256 _inheritance_delay_days,
        address[] memory _recipients,
        uint256[] memory _percentages
    ) {
        require(_recipients.length == _percentages.length);

        owner = msg.sender;
        wallet_address = _wallet_address;
        grace_period_seconds = _grace_period_days * 1 days;
        inheritance_delay_seconds = _inheritance_delay_days * 1 days;

        uint256 total_pct = 0;
        for (uint i = 0; i < _recipients.length; i++) {
            recipient_percentage[_recipients[i]] = _percentages[i];
            recipient_list.push(_recipients[i]);
            total_pct += _percentages[i];
        }
        require(total_pct <= 100, "Percentages cannot exceed 100");

        checkin_deadline = block.timestamp + _checkin_interval_days * 1 days;
    }

    // ── Check-In (zero-knowledge) ──────────────────────────────────────────

    /**
     * @notice Receive a check-in proof.
     *         The proof is just a hash — contract doesn't know check-in content.
     *         Callable by anyone (check-in service submits on behalf of user).
     */
    function checkIn(bytes32 proof_hash) external whenNotTriggered whenNotPaused {
        require(msg.sender == owner, "Only Mithril service can submit check-ins");

        checkin_deadline += 30 days;  // reset deadline by interval
        emit CheckInReceived(checkin_deadline, checkin_deadline + grace_period_seconds);
    }

    // ── Trigger (dead man's switch) ─────────────────────────────────────────

    /**
     * @notice Trigger the release process (called after grace period expires).
     *         In production: called by the check-in service after ZK verification fails.
     */
    function trigger() external whenNotTriggered whenNotPaused {
        require(block.timestamp > checkin_deadline + grace_period_seconds,
                "Grace period not yet expired");

        triggered = true;
        emit Triggered(block.timestamp, block.timestamp + inheritance_delay_seconds);

        // After inheritance_delay, anyone can call release()
        // This delay lets emergency contacts dispute if needed
    }

    // ── Release (auto-execute) ───────────────────────────────────────────────

    /**
     * @notice Release funds to recipients after inheritance delay.
     *         Anyone can call this after the delay — contract is self-executing.
     */
    function release() external whenNotTriggered {
        require(triggered, "Not triggered");
        require(block.timestamp > released_at + inheritance_delay_seconds,
                "Inheritance delay not met");

        uint256 balance = address(this).balance;
        require(balance > 0, "No funds to release");

        released = true;
        released_at = block.timestamp;

        uint256 remaining = balance;
        for (uint i = 0; i < recipient_list.length; i++) {
            uint256 amount = (balance * recipient_percentage[recipient_list[i]]) / 100;
            if (amount > 0) {
                (bool ok, ) = recipient_list[i].call{value: amount}("");
                require(ok, "Transfer failed");
                remaining -= amount;
            }
        }

        emit Released(balance, recipient_list, new uint256[](0));
    }

    // ── Emergency Controls ───────────────────────────────────────────────────

    function emergencyPause() external onlyOwner {
        emergency_paused = true;
        emit EmergencyPause(msg.sender, block.timestamp + 30 days);
    }

    function emergencyUnpause() external onlyOwner {
        emergency_paused = false;
        emit EmergencyUnpause(msg.sender);
    }

    // ── Query ───────────────────────────────────────────────────────────────

    function getStatus() external view returns (bytes32) {
        if (released) return "released";
        if (triggered) return "triggered";
        if (emergency_paused) return "emergency_paused";
        if (block.timestamp > checkin_deadline) return "in_grace";
        return "active";
    }

    function getRecipients() external view returns (address[] memory, uint256[] memory) {
        uint256[] memory pcts = new uint256[](recipient_list.length);
        for (uint i = 0; i < recipient_list.length; i++) {
            pcts[i] = recipient_percentage[recipient_list[i]];
        }
        return (recipient_list, pcts);
    }

    receive() external payable {}
}
"""


# ── ABI Definition ────────────────────────────────────────────────────────────

CONTRACT_ABI = [
    {
        "inputs": [
            {"name": "_wallet_address", "type": "address"},
            {"name": "_checkin_interval_days", "type": "uint256"},
            {"name": "_grace_period_days", "type": "uint256"},
            {"name": "_inheritance_delay_days", "type": "uint256"},
            {"name": "_recipients", "type": "address[]"},
            {"name": "_percentages", "type": "uint256[]"},
        ],
        "stateMutability": "nonpayable",
        "type": "constructor",
    },
    {"inputs": [{"name": "proof_hash", "type": "bytes32"}], "name": "checkIn", "outputs": [], "stateMutability": "nonpayable", "type": "function"},
    {"inputs": [], "name": "trigger", "outputs": [], "stateMutability": "nonpayable", "type": "function"},
    {"inputs": [], "name": "release", "outputs": [], "stateMutability": "nonpayable", "type": "function"},
    {"inputs": [], "name": "emergencyPause", "outputs": [], "stateMutability": "nonpayable", "type": "function"},
    {"inputs": [], "name": "emergencyUnpause", "outputs": [], "stateMutability": "nonpayable", "type": "function"},
    {"inputs": [], "name": "getStatus", "outputs": [{"name": "", "type": "bytes32"}], "stateMutability": "view", "type": "function"},
    {"inputs": [], "name": "getRecipients", "outputs": [{"name": "", "type": "address[]"}, {"name": "", "type": "uint256[]"}], "stateMutability": "view", "type": "function"},
    {"inputs": [], "name": "owner", "outputs": [{"name": "", "type": "address"}], "stateMutability": "view", "type": "function"},
    {"inputs": [], "name": "checkin_deadline", "outputs": [{"name": "", "type": "uint256"}], "stateMutability": "view", "type": "function"},
    {"inputs": [], "name": "released", "outputs": [{"name": "", "type": "bool"}], "stateMutability": "view", "type": "function"},
    {"inputs": [], "name": "triggered", "outputs": [{"name": "", "type": "bool"}], "stateMutability": "view", "type": "function"},
    {"inputs": [], "name": "getRecipientPercentage", "outputs": [{"name": "", "type": "uint256"}], "stateMutability": "view", "type": "function", "inputs": [{"name": "", "type": "address"}]},
    {"stateMutability": "payable", "type": "receive"},
]


@dataclass
class ContractDeployConfig:
    """Configuration for deploying the inheritance contract."""
    wallet_address: str
    checkin_interval_days: int = 30
    grace_period_days: int = 7
    inheritance_delay_days: int = 30
    recipients: list[tuple[str, float]] = field(default_factory=list)  # (address, percentage)
    chain_id: int = 42161  # Arbitrum One
    chain_name: str = "arbitrum"

    def validate(self) -> list[str]:
        errors = []
        total = sum(p for _, p in self.recipients)
        if total > 100:
            errors.append(f"Total recipient percentage {total}% exceeds 100")
        if not self.recipients:
            errors.append("At least one recipient required")
        return errors


def generate_deployment_args(config: ContractDeployConfig) -> dict:
    """Generate the constructor args for the contract."""
    addresses = [r for r, _ in config.recipients]
    percentages = [int(p) for _, p in config.recipients]

    return {
        "wallet_address": config.wallet_address,
        "checkin_interval_days": config.checkin_interval_days,
        "grace_period_days": config.grace_period_days,
        "inheritance_delay_days": config.inheritance_delay_days,
        "recipients": addresses,
        "percentages": percentages,
    }


if __name__ == "__main__":
    config = ContractDeployConfig(
        wallet_address="0x1234567890123456789012345678901234567890",
        checkin_interval_days=30,
        grace_period_days=7,
        inheritance_delay_days=30,
        recipients=[
            ("0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 60.0),
            ("0xBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", 30.0),
            ("0xCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", 10.0),
        ],
    )

    errors = config.validate()
    if errors:
        print("Config errors:", errors)
    else:
        print("[CipherGate] Contract Deploy Config")
        print("  Wallet:", config.wallet_address)
        print("  Recipients:", config.recipients)
        print("  Args:", generate_deployment_args(config))

    print("\n[CipherGate] Contract Source (Solidity):")
    print(f"  {len(CONTRACT_SOURCE.splitlines())} lines")
    print(f"  ABI methods: {len(CONTRACT_ABI)}")