// Deploys CosignerGuard through the standard CREATE2 factory, so it has the same address on
// every chain.   npm run deploy-guard -- <chainId> [<chainId> ...]
import { concatHex, createPublicClient, createWalletClient, getContractAddress, http, keccak256, stringToHex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { chain } from '../src/chains.js';
import { COSIGNER_GUARD_BYTECODE } from '../src/generated/contracts.js';
import type { Hex } from '../src/policy/types.js';

const FACTORY = '0x4e59b44847b379578588920ca78fbf26c0b4956c';
const salt = keccak256(stringToHex('LitCosignerGuard.1'));
const initCode = `0x${COSIGNER_GUARD_BYTECODE.replace(/^0x/, '')}` as Hex;
const address = getContractAddress({ opcode: 'CREATE2', from: FACTORY, salt, bytecode: initCode });
console.log(`CosignerGuard address: ${address}`);

const account = privateKeyToAccount(process.env.DEPLOYER_PRIVATE_KEY as Hex);
for (const id of process.argv.slice(2).map(Number)) {
  const c = chain(id);
  const transport = http(`https://${c.alchemyHost}/v2/${process.env.ALCHEMY_API_KEY}`);
  const pub = createPublicClient({ transport });
  if ((await pub.getCode({ address })) !== undefined) {
    console.log(`${c.name}: already deployed`);
    continue;
  }
  const wallet = createWalletClient({ account, transport, chain: { id, name: c.name, nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [] } } } });
  const hash = await wallet.sendTransaction({ to: FACTORY, data: concatHex([salt, initCode]) });
  const receipt = await pub.waitForTransactionReceipt({ hash });
  const code = await pub.getCode({ address });
  console.log(`${c.name}: ${receipt.status}, tx ${hash}, gas ${receipt.gasUsed}, code ${code ? (code.length - 2) / 2 : 0} bytes`);
  if (!code) process.exit(1);
}
