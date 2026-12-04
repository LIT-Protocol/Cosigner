// Deploys CosignerGuard, and a SignatureGate for each stock Safe fallback handler, through the
// standard CREATE2 factory, so each has the same address on every chain.
//   npm run deploy-guard -- <chainId> [<chainId> ...]
import { concatHex, createPublicClient, createWalletClient, getContractAddress, http, keccak256, stringToHex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { chain } from '../src/chains.js';
import { COSIGNER_GUARD_BYTECODE } from '../src/generated/contracts.js';
import type { Address, Hex } from '../src/policy/types.js';
import { FACTORY, GATE_SALT, STOCK_HANDLERS, gateAddress, gateInitCode } from '../src/server/gates.js';

const salt = keccak256(stringToHex('LitCosignerGuard.1'));
const initCode = `0x${COSIGNER_GUARD_BYTECODE.replace(/^0x/, '')}` as Hex;
const guard = getContractAddress({ opcode: 'CREATE2', from: FACTORY, salt, bytecode: initCode }).toLowerCase() as Address;
console.log(`CosignerGuard address: ${guard}`);

const account = privateKeyToAccount(process.env.DEPLOYER_PRIVATE_KEY as Hex);
for (const id of process.argv.slice(2).map(Number)) {
  const c = chain(id);
  const transport = http(`https://${c.alchemyHost}/v2/${process.env.ALCHEMY_API_KEY}`);
  const pub = createPublicClient({ transport });
  const wallet = createWalletClient({ account, transport, chain: { id, name: c.name, nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [] } } } });
  const deploy = async (what: string, address: Address, deploySalt: Hex, code: Hex) => {
    if ((await pub.getCode({ address })) !== undefined) {
      console.log(`${c.name}: ${what} already deployed at ${address}`);
      return;
    }
    const hash = await wallet.sendTransaction({ to: FACTORY, data: concatHex([deploySalt, code]) });
    const receipt = await pub.waitForTransactionReceipt({ hash });
    const deployed = await pub.getCode({ address });
    console.log(`${c.name}: ${what} at ${address}: ${receipt.status}, tx ${hash}, gas ${receipt.gasUsed}, code ${deployed ? (deployed.length - 2) / 2 : 0} bytes`);
    if (!deployed) process.exit(1);
  };
  await deploy('CosignerGuard', guard, salt, initCode);
  for (const inner of STOCK_HANDLERS) {
    // A gate refuses to be deployed in front of a handler that is not on this chain.
    if ((await pub.getCode({ address: inner })) === undefined) {
      console.log(`${c.name}: no stock handler at ${inner}, so no gate for it`);
      continue;
    }
    await deploy(`SignatureGate for ${inner}`, gateAddress(guard, inner), GATE_SALT, gateInitCode(guard, inner));
  }
}
