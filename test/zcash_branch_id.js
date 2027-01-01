/* global describe, it */

var assert = require('assert')
var Buffer = require('safe-buffer').Buffer
var bcrypto = require('../src/crypto')
var btemplates = require('../src/templates')
var ECPair = require('../src/ecpair')
var Transaction = require('../src/transaction')
var TransactionBuilder = require('../src/transaction_builder')
var NETWORKS = require('../src/networks')

// Activation heights and branch ids from librustzcash
// (components/zcash_protocol/src/consensus.rs).
var NU5 = 0xc2d6d0b4
var NU6 = 0xc8e71055
var NU6_1 = 0x4dec4df0
var NU6_2 = 0x5437f330
var NU6_3 = 0x37a5165b
var NU7 = 0x77190ad9
var NU8 = 0x42e13092

var MAINNET = [
  ['nu5', 1687104, NU5],
  ['nu6', 2726400, NU6],
  ['nu6.1', 3146400, NU6_1],
  ['nu6.2', 3364600, NU6_2],
  ['nu6.3', 3428143, NU6_3],
  ['nu7', 3543405, NU7],
  ['nu8', 3685000, NU8]
]
var TESTNET = [
  ['nu5', 1842420, NU5],
  ['nu6', 2976000, NU6],
  ['nu6.1', 3536500, NU6_1],
  ['nu6.2', 4052000, NU6_2],
  ['nu6.3', 4134000, NU6_3],
  ['nu7', 4465026, NU7],
  ['nu8', 4726000, NU8]
]

function table (network) {
  return network.networkUpgrades.map(function (u) {
    return [u.name, u.activationHeight, u.consensusBranchId]
  })
}

function v5Builder (network) {
  var txb = new TransactionBuilder(network)
  txb.setVersion(Transaction.ZCASH_NU5_VERSION)
  txb.addInput('aa'.repeat(32), 0)
  txb.addOutput(btemplates.pubKeyHash.output.encode(Buffer.alloc(20, 1)), 1000)
  return txb
}

function branchIdAt (network, height) {
  var txb = v5Builder(network)
  txb.setConsensusBranchIdForHeight(height)
  return txb.buildIncomplete().consensusBranchId
}

describe('Zcash consensus branch id by block height', function () {
  describe('upgrade schedule', function () {
    it('mainnet matches librustzcash', function () {
      assert.deepStrictEqual(table(NETWORKS.zcash), MAINNET)
    })

    it('testnet matches librustzcash', function () {
      assert.deepStrictEqual(table(NETWORKS.zcashTest), TESTNET)
    })

    it('the default v5 branch id is the last upgrade in the schedule', function () {
      ;[NETWORKS.zcash, NETWORKS.zcashTest].forEach(function (network) {
        var last = network.networkUpgrades[network.networkUpgrades.length - 1]
        assert.strictEqual(network.consensusBranchId[5], last.consensusBranchId)
      })
    })
  })

  ;[['mainnet', NETWORKS.zcash, MAINNET], ['testnet', NETWORKS.zcashTest, TESTNET]].forEach(function (c) {
    var name = c[0]
    var network = c[1]
    var schedule = c[2]

    describe(name + ' boundaries', function () {
      schedule.slice(1).forEach(function (u, i) {
        var before = schedule[i]
        it(u[0] + ': one block before, at and one block after ' + u[1], function () {
          assert.strictEqual(branchIdAt(network, u[1] - 1), before[2])
          assert.strictEqual(branchIdAt(network, u[1]), u[2])
          assert.strictEqual(branchIdAt(network, u[1] + 1), u[2])
        })
      })

      it('NU5 activation height itself', function () {
        assert.strictEqual(branchIdAt(network, schedule[0][1]), NU5)
      })

      it('far past the last upgrade stays on the last one', function () {
        assert.strictEqual(branchIdAt(network, 0xffffffff), NU8)
      })

      it('refuses a height before NU5, where v5 is not valid', function () {
        var txb = v5Builder(network)
        assert.throws(function () {
          txb.setConsensusBranchIdForHeight(schedule[0][1] - 1)
        }, /v5 transactions are not valid before NU5/)
      })
    })
  })

  describe('the chosen id goes into the transaction', function () {
    it('header and txid change with the branch id', function () {
      var nu7 = v5Builder(NETWORKS.zcash)
      nu7.setConsensusBranchIdForHeight(3684999)
      var nu8 = v5Builder(NETWORKS.zcash)
      nu8.setConsensusBranchIdForHeight(3685000)
      var hex7 = nu7.buildIncomplete().toHex()
      var hex8 = nu8.buildIncomplete().toHex()
      assert.strictEqual(hex7.slice(0, 24), '050000800a27a726d90a1977')
      assert.strictEqual(hex8.slice(0, 24), '050000800a27a7269230e142')
      assert.notStrictEqual(nu7.buildIncomplete().getId(), nu8.buildIncomplete().getId())
    })

    it('without a height, setVersion(5) keeps the network default', function () {
      assert.strictEqual(v5Builder(NETWORKS.zcash).buildIncomplete().consensusBranchId, NU8)
      assert.strictEqual(v5Builder(NETWORKS.zcashTest).buildIncomplete().consensusBranchId, NU8)
    })

    it('a co-signer keeps the id the first signer chose', function () {
      var network = NETWORKS.zcash
      var key = ECPair.fromWIF('L1Knwj9W3qK3qMKdTvmg3VfzUs3ij2LETTFhxza9LfD5dngnoLG1', network)
      var script = btemplates.pubKeyHash.output.encode(bcrypto.hash160(key.getPublicKeyBuffer()))
      var txb = v5Builder(network)
      txb.setConsensusBranchIdForHeight(3684999)
      txb.setPrevouts([{ value: 5000, script: script }])
      txb.sign(0, key, null, Transaction.SIGHASH_ALL, 5000)
      var partial = Transaction.fromHex(txb.buildIncomplete().toHex(), network)
      var txb2 = TransactionBuilder.fromTransaction(partial, network)
      assert.strictEqual(txb2.buildIncomplete().consensusBranchId, NU7)
    })
  })

  describe('guards', function () {
    it('is v5 only', function () {
      var txb = new TransactionBuilder(NETWORKS.zcash)
      txb.setVersion(Transaction.ZCASH_SAPLING_VERSION)
      assert.throws(function () {
        txb.setConsensusBranchIdForHeight(3685000)
      }, /consensusBranchId can only be set for Zcash v5 transactions/)
    })

    it('needs a network with an upgrade schedule', function () {
      var network = Object.assign({}, NETWORKS.zcash)
      delete network.networkUpgrades
      var txb = v5Builder(network)
      assert.throws(function () {
        txb.setConsensusBranchIdForHeight(3685000)
      }, /no network upgrade schedule/)
    })

    it('refuses a height that is not a 32-bit unsigned integer', function () {
      var txb = v5Builder(NETWORKS.zcash)
      ;[-1, 1.5, '3685000', 0x100000000].forEach(function (h) {
        assert.throws(function () { txb.setConsensusBranchIdForHeight(h) }, /Expected UInt32/)
      })
    })

    it('refuses to change the id of a signed transaction, allows the same id', function () {
      var network = NETWORKS.zcash
      var key = ECPair.fromWIF('L1Knwj9W3qK3qMKdTvmg3VfzUs3ij2LETTFhxza9LfD5dngnoLG1', network)
      var script = btemplates.pubKeyHash.output.encode(bcrypto.hash160(key.getPublicKeyBuffer()))
      var txb = v5Builder(network)
      txb.setConsensusBranchIdForHeight(3685000)
      txb.setPrevouts([{ value: 5000, script: script }])
      txb.sign(0, key, null, Transaction.SIGHASH_ALL, 5000)
      assert.throws(function () {
        txb.setConsensusBranchIdForHeight(3684999)
      }, /No, this would invalidate signatures/)
      txb.setConsensusBranchIdForHeight(3700000)
      assert.strictEqual(txb.buildIncomplete().consensusBranchId, NU8)
    })
  })
})
