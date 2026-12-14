import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  http,
  parseAbi,
  parseEther,
  parseEventLogs,
  zeroAddress,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { base } from 'viem/chains';

export const owner = privateKeyToAccount(process.env.BROWSER_TEST_KEY);
export const service = process.env.SERVICE_URL ?? 'http://localhost:8197';
export const fork = process.env.LOCAL_FORK === '1';
assert(
  fork ? service === 'http://localhost:8198' : ['http://localhost:8197', 'https://cosigner.litprotocol.com'].includes(service),
);
if (!fork) assert.equal(process.env.CONFIRM_LIVE_BASE, 'yes', 'This spends real Base ETH');
const transport = http(fork ? 'http://127.0.0.1:8567' : 'https://base-mainnet.g.alchemy.com/v2/' + process.env.ALCHEMY_API_KEY);
export const rpc = createPublicClient({ chain: base, transport });
export const wallet = createWalletClient({ account: owner, chain: base, transport });
export const abi = parseAbi([
  'function setup(address[],uint256,address,bytes,address,address,uint256,address)',
  'function createProxyWithNonce(address,bytes,uint256) returns (address)',
  'event ProxyCreation(address indexed proxy,address singleton)',
  'function execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes) payable returns (bool)',
  'function nonce() view returns (uint256)',
  'function getOwners() view returns (address[])',
  'event ExecutionSuccess(bytes32 indexed txHash,uint256 payment)',
]);
export const sent = async (hash) => {
  const receipt = await rpc.waitForTransactionReceipt({ hash });
  assert.equal(receipt.status, 'success');
  console.log('Confirmed', hash);
  return receipt;
};
export async function createSafe(v15 = false) {
  assert.equal(await rpc.getChainId(), 8453);
  const initializer = encodeFunctionData({
    abi,
    functionName: 'setup',
    args: [
      [owner.address],
      1n,
      zeroAddress,
      '0x',
      v15 ? '0x3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4' : '0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99',
      zeroAddress,
      0n,
      zeroAddress,
    ],
  });
  const receipt = await sent(
    await wallet.writeContract({
      address: '0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67',
      abi,
      functionName: 'createProxyWithNonce',
      args: [
        v15 ? '0xEdd160fEBBD92E350D4D398fb636302fccd67C7e' : '0x29fcB43b46531BcA003ddC8FCB67FFE91900C762',
        initializer,
        BigInt(Date.now()),
      ],
    }),
  );
  const safe = parseEventLogs({ abi, eventName: 'ProxyCreation', logs: receipt.logs })[0].args.proxy;
  console.log('Test Safe', safe);
  await sent(await wallet.sendTransaction({ to: safe, value: parseEther(fork ? '0.000001' : '0.0000005') }));
  return safe;
}

export async function enroll(page, safe) {
  await page.goto(service + '/app');
  const button = (name) => page.getByRole('button', { name, exact: true });
  await button('Sign in with a Safe owner wallet').click();
  await page.locator('#add-chain').selectOption('8453');
  await page.locator('#add-address').fill(safe);
  await page.locator('#add-name').fill('Browser test');
  await button('Add Safe').click();
  await page.getByRole('link', { name: 'Rules', exact: true }).click();
  await page.locator('#known-name').fill('Test owner');
  await page.locator('#known-address').fill(owner.address);
  await button('Add').click();
  await button('Save rules').click();
  await page.getByText('Rules are saved.', { exact: true }).waitFor();
  await page.getByRole('link', { name: 'Enforcement', exact: true }).click();
  await page.locator('#exit-days').selectOption('1');
  const download = page.waitForEvent('download');
  await button('Download the file').click();
  const path = await (await download).path();
  const file = JSON.parse(readFileSync(path, 'utf8'));
  assert.equal(file.chainId, '8453');
  assert.equal(file.meta.createdFromSafeAddress, safe);
  assert.equal(file.transactions.length, 3);
  return { path, file };
}
