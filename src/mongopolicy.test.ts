import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import type { EffectivePolicy } from './config.js';
import { checkCollection, checkFind, checkPipeline, pathMatches, protectDocs } from './mongopolicy.js';

const policy: EffectivePolicy = {
  tablesDeny: ['secrets'],
  columnsDeny: ['password', 'profile.ssn'],
  columnsMask: ['email'],
  redact: [],
  maskStyle: 'redact',
  confirmWrites: true,
  rateLimit: 120,
};

describe('mongo policy', () => {
  it('matches paths and suffixes', () => {
    assert.equal(pathMatches('email', 'email'), true);
    assert.equal(pathMatches('email', 'orders.email'), true);
    assert.equal(pathMatches('profile.ssn', 'profile.ssn'), true);
    assert.equal(pathMatches('profile.ssn', 'profile'), false);
  });

  it('checks collections, including $lookup and $unionWith targets', () => {
    assert.equal(checkCollection(policy, 'app', 'secrets').ok, false);
    assert.equal(checkCollection(policy, 'app', 'orders').ok, true);
    assert.equal(checkPipeline(policy, 'app', [{ $lookup: { from: 'secrets', localField: 'a', foreignField: 'b', as: 's' } }]).ok, false);
    assert.equal(checkPipeline(policy, 'app', [{ $unionWith: { coll: 'secrets' } }]).ok, false);
  });

  it('blocks denied fields in filters and any reference that could copy protected fields', () => {
    assert.equal(checkFind(policy, { password: 'x' }).ok, false);
    assert.equal(checkFind(policy, { profile: { ssn: '1' } }).ok, false);
    assert.equal(checkFind(policy, { $expr: { $eq: ['$password', 'x'] } }).ok, false);
    assert.equal(checkFind(policy, { email: 'a@b.com' }).ok, true);
    assert.equal(checkFind(policy, {}, { e: '$email' }).ok, false);
    assert.equal(checkPipeline(policy, 'app', [{ $project: { x: '$email' } }]).ok, false);
    assert.equal(checkPipeline(policy, 'app', [{ $group: { _id: '$email' } }]).ok, false);
    assert.equal(checkPipeline(policy, 'app', [{ $replaceRoot: { newRoot: '$profile' } }]).ok, false);
    assert.equal(checkPipeline(policy, 'app', [{ $project: { all: '$$ROOT' } }]).ok, false);
    assert.equal(checkPipeline(policy, 'app', [{ $project: { e: { $map: { input: '$orders', in: '$$this.email' } } } }]).ok, false);
    assert.equal(checkPipeline(policy, 'app', [{ $project: { e: { $getField: 'email' } } }]).ok, false);
    assert.equal(checkPipeline(policy, 'app', [{ $match: { email: /x/ } }, { $sort: { email: 1 } }, { $project: { email: 1 } }]).ok, true);
  });

  it('strips denied fields and masks masked ones in results, at any depth', () => {
    const [doc] = protectDocs([{ _id: 1, email: 'a@b.com', password: 'p', profile: { ssn: '1', city: 'Cairo' }, orders: [{ email: 'c@d.com' }] }], policy);
    assert.deepEqual(doc, { _id: 1, email: '[MASKED]', profile: { city: 'Cairo' }, orders: [{ email: '[MASKED]' }] });
  });
});

describe('mongo masked fields in filters', () => {
  it('allows comparing as-is, blocks conversions', () => {
    assert.equal(checkFind(policy, { $expr: { $eq: ['$email', 'x'] } }).ok, true);
    assert.equal(checkFind(policy, { $expr: { $eq: [{ $toInt: '$email' }, 1] } }).ok, false);
    assert.equal(checkFind(policy, { $expr: { $eq: [{ $convert: { input: '$email', to: 'int' } }, 1] } }).ok, false);
    assert.equal(checkPipeline(policy, undefined, [{ $match: { $expr: { $gt: [{ $strLenCP: '$email' }, 3] } } }]).ok, false);
  });
});
