import time
import json
import hashlib
from dataclasses import dataclass
from typing import Dict, List, Tuple, Optional, Set

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature


COIN: int = 100_000_000
BLOCK_REWARD: int = 50 * COIN
MAX_BLOCK_TRANSACTIONS: int = 100
TARGET_BLOCK_TIME_SECONDS: int = 15
DIFFICULTY_INTERVAL: int = 10
MIN_DIFFICULTY: int = 2
MAX_DIFFICULTY: int = 4
MAX_FUTURE_BLOCK_TIME_SECONDS: int = 2 * 60 * 60
MINING_NONCE_BATCH_SIZE: int = 500_000
GENESIS_PREVIOUS_HASH: str = "0" * 64
COINBASE_SENDER: str = "COINBASE"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(data: object) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def satoshis_to_coin(amount: int) -> str:
    whole = amount // COIN
    fraction = amount % COIN
    return f"{whole}.{fraction:08d}"


def coin_to_satoshis(value: str) -> int:
    text = value.strip()

    if not text:
        raise ValueError("Amount cannot be empty.")
    if text.startswith("-"):
        raise ValueError("Amount cannot be negative.")

    if "." in text:
        whole_text, fraction_text = text.split(".", 1)
    else:
        whole_text, fraction_text = text, ""

    if not whole_text:
        whole_text = "0"

    if not whole_text.isdigit() or (not fraction_text.isdigit() and fraction_text != ""):
        raise ValueError("Amount must be numeric.")

    if len(fraction_text) > 8:
        raise ValueError("Amount cannot have more than eight decimal places.")

    whole = int(whole_text)
    fraction = int(fraction_text.ljust(8, "0") or "0")
    amount = whole * COIN + fraction

    if amount <= 0:
        raise ValueError("Amount must be greater than zero.")

    return amount


def leading_zero_difficulty(hash_hex: str, difficulty: int) -> bool:
    return hash_hex.startswith("0" * difficulty)


def public_key_to_address(public_key_hex: str) -> str:
    public_key_bytes = bytes.fromhex(public_key_hex)
    return sha256_hex(public_key_bytes)[:40]


@dataclass(frozen=True)
class TxInput:
    tx_id: str
    output_index: int
    signature_hex: str
    public_key_hex: str

    def to_dict(self, include_signature: bool = True) -> Dict[str, object]:
        data: Dict[str, object] = {
            "tx_id": self.tx_id,
            "output_index": self.output_index,
            "public_key_hex": self.public_key_hex,
        }
        if include_signature:
            data["signature_hex"] = self.signature_hex
        return data


@dataclass(frozen=True)
class TxOutput:
    address: str
    amount: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "address": self.address,
            "amount": self.amount,
        }


@dataclass(frozen=True)
class Transaction:
    inputs: Tuple[TxInput, ...]
    outputs: Tuple[TxOutput, ...]
    timestamp: int
    memo: str = ""

    def to_dict(self, include_signatures: bool = True) -> Dict[str, object]:
        return {
            "inputs": [
                tx_input.to_dict(include_signature=include_signatures)
                for tx_input in self.inputs
            ],
            "outputs": [tx_output.to_dict() for tx_output in self.outputs],
            "timestamp": self.timestamp,
            "memo": self.memo,
        }

    def unsigned_payload(self) -> bytes:
        return canonical_json(self.to_dict(include_signatures=False))

    def tx_id(self) -> str:
        return sha256_hex(self.unsigned_payload())

    def is_coinbase(self) -> bool:
        return len(self.inputs) == 0


class Wallet:
    def __init__(self) -> None:
        self.private_key = ec.generate_private_key(ec.SECP256K1())
        self.public_key = self.private_key.public_key()

    def public_key_hex(self) -> str:
        data = self.public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        return data.hex()

    def address(self) -> str:
        return public_key_to_address(self.public_key_hex())

    def sign(self, payload: bytes) -> str:
        signature = self.private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
        return signature.hex()


class Blockchain:
    def __init__(self) -> None:
        self.chain: List[Block] = [self.create_genesis_block()]
        self.utxos: Dict[Tuple[str, int], TxOutput] = {}
        self.mempool: List[Transaction] = []

    def create_genesis_block(self) -> Block:
        return Block(
            index=0,
            previous_hash=GENESIS_PREVIOUS_HASH,
            timestamp=0,
            difficulty=MIN_DIFFICULTY,
            nonce=0,
            extra_nonce=0,
            transactions=tuple(),
        )

    def latest_block(self) -> Block:
        return self.chain[-1]

    def create_coinbase_transaction(
        self,
        miner_address: str,
        reward: int,
        extra_nonce: int,
    ) -> Transaction:
        if reward <= 0:
            raise ValueError("Coinbase reward must be greater than zero.")
        if not miner_address:
            raise ValueError("Miner address cannot be empty.")

        return Transaction(
            inputs=tuple(),
            outputs=(TxOutput(address=miner_address, amount=reward),),
            timestamp=int(time.time()),
            memo=f"{COINBASE_SENDER}:{extra_nonce}",
        )

    def calculate_expected_difficulty(self, chain_state: List[Block]) -> int:
        latest = chain_state[-1]
        current_difficulty = latest.difficulty

        if len(chain_state) < DIFFICULTY_INTERVAL + 1:
            return current_difficulty

        if len(chain_state) % DIFFICULTY_INTERVAL != 0:
            return current_difficulty

        start_block = chain_state[-DIFFICULTY_INTERVAL]
        end_block = latest

        if start_block.timestamp <= 0 or end_block.timestamp <= 0:
            return current_difficulty

        actual_time = max(1, end_block.timestamp - start_block.timestamp)
        expected_time = DIFFICULTY_INTERVAL * TARGET_BLOCK_TIME_SECONDS

        if actual_time < expected_time // 2:
            return min(MAX_DIFFICULTY, current_difficulty + 1)

        if actual_time > expected_time * 2:
            return max(MIN_DIFFICULTY, current_difficulty - 1)

        return current_difficulty

    def expected_difficulty_for_next_block(self) -> int:
        return self.calculate_expected_difficulty(self.chain)

    def get_balance(self, address: str) -> int:
        return sum(output.amount for output in self.utxos.values() if output.address == address)

    def find_spendable_outputs_from_set(
        self, 
        address: str, 
        amount: int, 
        utxo_set: Dict[Tuple[str, int], TxOutput]
    ) -> Tuple[List[Tuple[Tuple[str, int], TxOutput]], int]:
        selected: List[Tuple[Tuple[str, int], TxOutput]] = []
        total = 0

        for key, output in sorted(utxo_set.items(), key=lambda item: item[0]):
            if output.address != address:
                continue

            selected.append((key, output))
            total += output.amount

            if total >= amount:
                return selected, total

        raise ValueError("Insufficient funds.")

    def create_transaction(
        self,
        sender_wallet: Wallet,
        receiver_address: str,
        amount: int,
        fee: int,
    ) -> Transaction:
        if amount <= 0:
            raise ValueError("Amount must be greater than zero.")
        if fee < 0:
            raise ValueError("Fee cannot be negative.")
        if not receiver_address:
            raise ValueError("Receiver address cannot be empty.")

        sender_address = sender_wallet.address()
        required_amount = amount + fee

        simulated_utxos = dict(self.utxos)
        for tx in self.mempool:
            if tx.is_coinbase():
                continue
            for tx_in in tx.inputs:
                in_key = (tx_in.tx_id, tx_in.output_index)
                if in_key in simulated_utxos:
                    del simulated_utxos[in_key]
            
            current_tx_id = tx.tx_id()
            for out_idx, tx_out in enumerate(tx.outputs):
                simulated_utxos[(current_tx_id, out_idx)] = tx_out

        selected_outputs, selected_total = self.find_spendable_outputs_from_set(
            sender_address, required_amount, simulated_utxos
        )

        inputs_without_signatures = tuple(
            TxInput(
                tx_id=key[0],
                output_index=key[1],
                signature_hex="",
                public_key_hex=sender_wallet.public_key_hex(),
            )
            for key, _ in selected_outputs
        )

        outputs: List[TxOutput] = [TxOutput(address=receiver_address, amount=amount)]
        change = selected_total - required_amount
        if change > 0:
            outputs.append(TxOutput(address=sender_address, amount=change))

        unsigned_transaction = Transaction(
            inputs=inputs_without_signatures,
            outputs=tuple(outputs),
            timestamp=int(time.time()),
        )

        signature = sender_wallet.sign(unsigned_transaction.unsigned_payload())

        signed_inputs = tuple(
            TxInput(
                tx_id=tx_input.tx_id,
                output_index=tx_input.output_index,
                signature_hex=signature,
                public_key_hex=tx_input.public_key_hex,
            )
            for tx_input in inputs_without_signatures
        )

        return Transaction(
            inputs=signed_inputs,
            outputs=tuple(outputs),
            timestamp=unsigned_transaction.timestamp,
        )

    def verify_transaction_signature(self, transaction: Transaction, tx_input: TxInput) -> bool:
        try:
            public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256K1(),
                bytes.fromhex(tx_input.public_key_hex),
            )
            public_key.verify(
                bytes.fromhex(tx_input.signature_hex),
                transaction.unsigned_payload(),
                ec.ECDSA(hashes.SHA256()),
            )
            return True
        except (ValueError, InvalidSignature):
            return False

    def validate_transaction(
        self,
        transaction: Transaction,
        working_utxos: Dict[Tuple[str, int], TxOutput],
        allow_coinbase: bool,
    ) -> bool:
        if transaction.is_coinbase():
            if not allow_coinbase:
                return False
            if len(transaction.outputs) != 1:
                return False
            if transaction.outputs[0].amount <= 0:
                return False
            return True

        if len(transaction.inputs) == 0 or len(transaction.outputs) == 0:
            return False

        input_total = 0
        seen_inputs: Set[Tuple[str, int]] = set()

        for tx_input in transaction.inputs:
            key = (tx_input.tx_id, tx_input.output_index)

            if key in seen_inputs:
                return False
            seen_inputs.add(key)

            referenced_output = working_utxos.get(key)
            if referenced_output is None:
                return False

            if public_key_to_address(tx_input.public_key_hex) != referenced_output.address:
                return False

            if not self.verify_transaction_signature(transaction, tx_input):
                return False

            input_total += referenced_output.amount

        output_total = 0
        for output in transaction.outputs:
            if not output.address:
                return False
            if output.amount <= 0:
                return False
            output_total += output.amount

        if input_total < output_total:
            return False

        return True

    def transaction_fee(
        self,
        transaction: Transaction,
        working_utxos: Dict[Tuple[str, int], TxOutput],
    ) -> int:
        if transaction.is_coinbase():
            return 0

        input_total = 0
        output_total = sum(output.amount for output in transaction.outputs)

        for tx_input in transaction.inputs:
            output = working_utxos.get((tx_input.tx_id, tx_input.output_index))
            if output is None:
                raise ValueError("Referenced UTXO does not exist.")
            input_total += output.amount

        return input_total - output_total

    def apply_transaction_to_utxos(
        self,
        transaction: Transaction,
        working_utxos: Dict[Tuple[str, int], TxOutput],
        allow_coinbase: bool,
    ) -> None:
        if not self.validate_transaction(transaction, working_utxos, allow_coinbase=allow_coinbase):
            raise ValueError("Invalid transaction.")

        if not transaction.is_coinbase():
            for tx_input in transaction.inputs:
                del working_utxos[(tx_input.tx_id, tx_input.output_index)]

        tx_id = transaction.tx_id()
        for output_index, output in enumerate(transaction.outputs):
            working_utxos[(tx_id, output_index)] = output

    def add_transaction_to_mempool(self, transaction: Transaction) -> None:
        working_utxos = dict(self.utxos)
        for tx in self.mempool:
            self.apply_transaction_to_utxos(tx, working_utxos, allow_coinbase=False)

        if not self.validate_transaction(transaction, working_utxos, allow_coinbase=False):
            raise ValueError("Invalid transaction.")

        existing_ids = {existing_transaction.tx_id() for existing_transaction in self.mempool}
        if transaction.tx_id() in existing_ids:
            raise ValueError("Transaction already exists in mempool.")

        self.mempool.append(transaction)

    def select_mempool_transactions(self) -> Tuple[Transaction, ...]:
        selected: List[Transaction] = []
        working_utxos = dict(self.utxos)
        candidates = list(self.mempool)

        while candidates and len(selected) < MAX_BLOCK_TRANSACTIONS:
            valid_candidates: List[Tuple[int, str, Transaction]] = []

            for transaction in candidates:
                if not self.validate_transaction(transaction, working_utxos, allow_coinbase=False):
                    continue
                try:
                    fee = self.transaction_fee(transaction, working_utxos)
                except ValueError:
                    continue
                valid_candidates.append((fee, transaction.tx_id(), transaction))

            if not valid_candidates:
                break

            valid_candidates.sort(key=lambda item: (-item[0], item[1]))
            _, _, best_transaction = valid_candidates[0]
            selected.append(best_transaction)
            self.apply_transaction_to_utxos(best_transaction, working_utxos, allow_coinbase=False)
            candidates.remove(best_transaction)

        return tuple(selected)

    def validate_block_stateless(
        self,
        block: Block,
        history: List[Block],
        working_utxos: Dict[Tuple[str, int], TxOutput],
    ) -> None:
        if block.index != len(history):
            raise ValueError("Invalid block index.")

        latest_block = history[-1]
        if block.previous_hash != latest_block.block_hash():
            raise ValueError("Invalid previous hash.")

        expected_difficulty = self.calculate_expected_difficulty(history)
        if block.difficulty != expected_difficulty:
            raise ValueError("Invalid difficulty.")

        if block.timestamp < latest_block.timestamp:
            raise ValueError("Invalid timestamp.")

        if block.timestamp > int(time.time()) + MAX_FUTURE_BLOCK_TIME_SECONDS:
            raise ValueError("Block timestamp is too far in the future.")

        if not leading_zero_difficulty(block.block_hash(), block.difficulty):
            raise ValueError("Invalid proof of work.")

        if len(block.transactions) == 0:
            raise ValueError("Block must contain a coinbase transaction.")

        coinbase_transactions = [tx for tx in block.transactions if tx.is_coinbase()]
        if len(coinbase_transactions) != 1:
            raise ValueError("Block must contain exactly one coinbase transaction.")

        if block.transactions[0] != coinbase_transactions[0]:
            raise ValueError("Coinbase transaction must be first.")

        total_fees = 0
        temporary_utxos = dict(working_utxos)

        for transaction in block.transactions[1:]:
            if not self.validate_transaction(transaction, temporary_utxos, allow_coinbase=False):
                raise ValueError("Invalid regular transaction.")
            total_fees += self.transaction_fee(transaction, temporary_utxos)
            self.apply_transaction_to_utxos(transaction, temporary_utxos, allow_coinbase=False)

        coinbase = block.transactions[0]
        if coinbase.outputs[0].amount != BLOCK_REWARD + total_fees:
            raise ValueError("Invalid coinbase reward.")

        self.apply_transaction_to_utxos(coinbase, temporary_utxos, allow_coinbase=True)
        working_utxos.clear()
        working_utxos.update(temporary_utxos)

    def validate_block(self, block: Block, working_utxos: Dict[Tuple[str, int], TxOutput]) -> None:
        self.validate_block_stateless(block, self.chain, working_utxos)

    def add_block(self, block: Block) -> None:
        temporary_utxos = dict(self.utxos)
        self.validate_block(block, temporary_utxos)
        self.utxos = temporary_utxos
        self.chain.append(block)

        mined_transaction_ids = {tx.tx_id() for tx in block.transactions if not tx.is_coinbase()}
        self.mempool = [tx for tx in self.mempool if tx.tx_id() not in mined_transaction_ids]

    def calculate_total_fee_for_ordered_transactions(self, transactions: Tuple[Transaction, ...]) -> int:
        working_utxos = dict(self.utxos)
        total_fee = 0
        for transaction in transactions:
            total_fee += self.transaction_fee(transaction, working_utxos)
            self.apply_transaction_to_utxos(transaction, working_utxos, allow_coinbase=False)
        return total_fee

    def mine_block(self, miner_address: str) -> Block:
        if not miner_address:
            raise ValueError("Miner address cannot be empty.")

        difficulty = self.expected_difficulty_for_next_block()
        previous_hash = self.latest_block().block_hash()
        index = len(self.chain)
        extra_nonce = 0
        selected_transactions = self.select_mempool_transactions()
        fee_total = self.calculate_total_fee_for_ordered_transactions(selected_transactions)

        while True:
            coinbase_transaction = self.create_coinbase_transaction(
                miner_address=miner_address,
                reward=BLOCK_REWARD + fee_total,
                extra_nonce=extra_nonce,
            )
            block_transactions = (coinbase_transaction,) + selected_transactions
            timestamp = max(int(time.time()), self.latest_block().timestamp)

            for nonce in range(MINING_NONCE_BATCH_SIZE):
                candidate_block = Block(
                    index=index,
                    previous_hash=previous_hash,
                    timestamp=timestamp,
                    difficulty=difficulty,
                    nonce=nonce,
                    extra_nonce=extra_nonce,
                    transactions=block_transactions,
                )

                if leading_zero_difficulty(candidate_block.block_hash(), difficulty):
                    self.add_block(candidate_block)
                    return candidate_block

            extra_nonce += 1

    def rebuild_utxos_from_chain(self) -> Dict[Tuple[str, int], TxOutput]:
        rebuilt_utxos: Dict[Tuple[str, int], TxOutput] = {}

        for block_index, block in enumerate(self.chain):
            if block_index == 0:
                if block != self.create_genesis_block():
                    raise ValueError("Invalid genesis block.")
                continue

            self.validate_block_stateless(block, self.chain[:block_index], rebuilt_utxos)

        return rebuilt_utxos

    def validate_full_chain(self) -> bool:
        try:
            rebuilt_utxos = self.rebuild_utxos_from_chain()
            return rebuilt_utxos == self.utxos
        except ValueError:
            return False


@dataclass(frozen=True)
class Block:
    index: int
    previous_hash: str
    timestamp: int
    difficulty: int
    nonce: int
    extra_nonce: int
    transactions: Tuple[Transaction, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "previous_hash": self.previous_hash,
            "timestamp": self.timestamp,
            "difficulty": self.difficulty,
            "nonce": self.nonce,
            "extra_nonce": self.extra_nonce,
            "transactions": [
                transaction.to_dict(include_signatures=True)
                for transaction in self.transactions
            ],
        }

    def block_hash(self) -> str:
        return sha256_hex(canonical_json(self.to_dict()))


def run_demo() -> None:
    blockchain = Blockchain()

    miner_wallet = Wallet()
    alice_wallet = Wallet()
    bob_wallet = Wallet()
    carol_wallet = Wallet()

    blockchain.mine_block(miner_wallet.address())

    funding_transaction = blockchain.create_transaction(
        sender_wallet=miner_wallet,
        receiver_address=alice_wallet.address(),
        amount=10 * COIN,
        fee=1_000,
    )
    blockchain.add_transaction_to_mempool(funding_transaction)
    blockchain.mine_block(miner_wallet.address())

    payment_transaction = blockchain.create_transaction(
        sender_wallet=alice_wallet,
        receiver_address=bob_wallet.address(),
        amount=2 * COIN,
        fee=2_000,
    )
    blockchain.add_transaction_to_mempool(payment_transaction)

    another_payment_transaction = blockchain.create_transaction(
        sender_wallet=alice_wallet,
        receiver_address=carol_wallet.address(),
        amount=1 * COIN,
        fee=3_000,
    )
    blockchain.add_transaction_to_mempool(another_payment_transaction)

    blockchain.mine_block(miner_wallet.address())

    print("Blocks mined:", len(blockchain.chain) - 1)
    print("Latest block hash:", blockchain.latest_block().block_hash())
    print("Chain valid:", blockchain.validate_full_chain())
    print("Miner balance:", satoshis_to_coin(blockchain.get_balance(miner_wallet.address())))
    print("Alice balance:", satoshis_to_coin(blockchain.get_balance(alice_wallet.address())))
    print("Bob balance:", satoshis_to_coin(blockchain.get_balance(bob_wallet.address())))
    print("Carol balance:", satoshis_to_coin(blockchain.get_balance(carol_wallet.address())))


if __name__ == "__main__":
    run_demo()