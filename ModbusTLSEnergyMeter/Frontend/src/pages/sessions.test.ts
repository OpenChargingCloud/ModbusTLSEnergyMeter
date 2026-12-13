// The sessions page drawn against a stand-in meter: who is charging, typed
// and not started yet, outlives a reading being signed on its own and the
// document being put away beside it; a session started and stopped shows the
// key and then the document; a start the meter refuses says why and keeps
// what is typed.

import { asked, field, open, refused, said, submit, type, until, type Asked } from '../../test/meter.ts';

import { strict as assert } from 'node:assert';
import { test } from 'node:test';

import type { PublicKeyOut, SessionState } from '../api/client.ts';

const { sessionsPage } = await import('./sessions.ts');


const aPublicKey: PublicKeyOut = {
    keyId:          'p256',
    algorithm:      'secp256r1',
    fingerprint:    'p256-fingerprint',
    publicKey:      'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE',
    encoding:       'base64',
    format:         'SubjectPublicKeyInfo',
    rawPublicKey:   '04ab',
    ocmfAlgorithm:  'ECDSA-secp256r1-SHA256'
};

/** A meter with no session yet, that starts, stops and signs as asked - or refuses to start. */
function aMeter(refusesToStart = false): (one: Asked) => unknown {

    let state: SessionState = { running: false, session: null, last: null };

    return ({ method, path, body }) => {

        if (method === 'GET' && path === '/sessions')
            return state;

        if (method === 'POST' && path === '/signedMeterValues')
            return { format: 'OCMF', timestamp: '2026-10-04T10:00:00Z', ocmf: 'OCMF|{"FV":"1.0"}|{"SD":"30"}', publicKey: aPublicKey };

        if (method === 'POST' && path === '/sessions/start') {

            if (refusesToStart)
                return refused(409, 'A session is running already.');

            const startBody = (body ?? {}) as { identification?: string; tariffText?: string; stationSessionId?: string };

            state = {
                running: true,
                session: {
                    sessionId:         's-1',
                    startedAt:         '2026-10-04T10:00:00Z',
                    startValue:        1000,
                    unit:              'Wh',
                    keyId:             'p256',
                    identification:    startBody.identification ?? null,
                    tariffText:        startBody.tariffText ?? null,
                    stationSessionId:  startBody.stationSessionId ?? null,
                    tariffChanges:     [],
                    pending:           null
                },
                last: null
            };

            return { timestamp: '2026-10-04T10:00:00Z', sessionId: 's-1', startValue: 1000, unit: 'Wh', publicKey: aPublicKey };

        }

        if (method === 'POST' && path === '/sessions/tariff-change') {

            const req = (body ?? {}) as { tariffText?: string; at?: string };

            if (req.at && state.session) {
                state.session.pending = { at: req.at, tariffText: req.tariffText ?? null };
                return { sessionId: state.session.sessionId, pending: state.session.pending };
            }

            if (state.session) {
                const reading = { timestamp: '2026-10-04T10:30:00Z', value: 2.1, unit: 'kWh', timeSync: 'S', tariffText: req.tariffText ?? null };
                state.session.tariffChanges = [ ...(state.session.tariffChanges ?? []), reading ];
                return { sessionId: state.session.sessionId, ...reading, tariffChanges: state.session.tariffChanges.length };
            }

            return refused(409, 'No charging session is running here.');

        }

        if (method === 'POST' && path === '/sessions/stop') {
            state = {
                running: false,
                session: null,
                last: {
                    sessionId:     's-1',
                    startedAt:     '2026-10-04T10:00:00Z',
                    stoppedAt:     '2026-10-04T11:00:00Z',
                    startValue:    1000,
                    stopValue:     3500,
                    energy_kWh:    2.5,
                    unit:          'Wh',
                    ocmf:          'OCMF|{"FV":"1.0"}|{"SD":"session"}',
                    keyId:         'p256',
                    publicKey:     aPublicKey.publicKey,
                    encoding:      aPublicKey.encoding,
                    tariffChanges: state.session?.tariffChanges ?? []
                }
            };
            return { timestamp: '2026-10-04T11:00:00Z', sessionId: 's-1', startValue: 1000, stopValue: 3500,
                     energy_kWh: 2.5, unit: 'Wh', ocmf: 'OCMF|{"FV":"1.0"}|{"SD":"session"}', publicKey: aPublicKey };
        }

        return undefined;

    };

}

const drawn = (root: HTMLElement) => root.querySelector('#start-form') !== null;


test('who is charging, and its focus, outlives a reading being signed on its own and put away', async () => {

    const root  = await open(sessionsPage, '/sessions', [ 'meter:read', 'meter:run' ], aMeter(), drawn);
    const who   = field(root, '#start-form', 'identification');

    type(who, 'DEADBEEF01', 3);

    root.querySelector<HTMLButtonElement>('[data-value="ocmf"]')!.click();

    await until(() => root.querySelector<HTMLTextAreaElement>('#document')?.value.includes('"SD":"30"') === true,
                'the signed reading was not shown');

    let after = field(root, '#start-form', 'identification');

    assert.ok(after === who, 'the field was drawn anew when the reading was shown');
    assert.equal(after.value, 'DEADBEEF01');
    assert.ok(document.activeElement === who, 'the field lost the focus when the reading was shown');
    assert.equal(after.selectionStart, 3);

    root.querySelector<HTMLButtonElement>('#dismiss-document')!.click();

    await until(() => root.querySelector('#document') === null, 'the reading was not put away');

    after = field(root, '#start-form', 'identification');

    assert.ok(after === who, 'the field was drawn anew when the reading was put away');
    assert.equal(after.value, 'DEADBEEF01');

});


test('a session started shows its key, and stopped, its document', async () => {

    const root = await open(sessionsPage, '/sessions', [ 'meter:read', 'meter:run' ], aMeter(), drawn);

    type(field(root, '#start-form', 'identification'), 'DEADBEEF01');

    submit(root, '#start-form');

    await until(() => root.querySelector('#stop') !== null, 'the session did not show as running');

    assert.equal(root.querySelector<HTMLTextAreaElement>('#document-key')!.value, aPublicKey.publicKey);
    assert.ok(root.querySelector('#document') === null, 'a document was shown before the session stopped');
    assert.deepEqual(asked.find(one => one.path === '/sessions/start')?.body, { identification: 'DEADBEEF01' });

    root.querySelector<HTMLButtonElement>('#stop')!.click();

    await until(() => root.querySelector<HTMLTextAreaElement>('#document')?.value.includes('"SD":"session"') === true,
                'the signed session was not shown');

    await until(() => drawn(root), 'there is no form to start the next session with');
    assert.equal(field(root, '#start-form', 'identification').value, '', 'the next session started with the last one\'s name');

});


test('a start the meter refuses says why, and keeps what is typed', async () => {

    const root  = await open(sessionsPage, '/sessions', [ 'meter:read', 'meter:run' ], aMeter(true), drawn);
    const who   = field(root, '#start-form', 'identification');

    type(who, 'DEADBEEF01');

    submit(root, '#start-form');

    await until(() => root.querySelector('#session-error')!.textContent === 'A session is running already.',
                'the refusal was not said');

    assert.ok(field(root, '#start-form', 'identification') === who, 'the field was drawn anew');
    assert.equal(who.value, 'DEADBEEF01');

});


test('somebody who may only watch can neither start, stop nor sign', async () => {

    const root = await open(sessionsPage, '/sessions', [ 'meter:read' ], aMeter(),
                            root => root.querySelector('.card') !== null);

    assert.ok(root.querySelector('#start-form') === null, 'there is a form to start a session with');
    assert.ok(root.querySelector('[data-value]') === null, 'there is a button to sign a reading with');
    assert.match(root.querySelector('.notice')!.textContent!, /watch a charging session/);

});


test('Reload asks before it throws a session half started away, and then reads the page again with the form empty', async () => {

    const root    = await open(sessionsPage, '/sessions', [ 'meter:read', 'meter:run' ], aMeter(), drawn);

    type(field(root, '#start-form', 'identification'), 'DEADBEEF01');

    const before  = asked.length;

    root.querySelector<HTMLButtonElement>('#reload')!.click();

    await until(() => asked.slice(before).some(one => one.method === 'GET' && one.path === '/sessions'), 'Reload did not read the page again');
    await until(() => field(root, '#start-form', 'identification').value === '', 'Reload kept what was typed');

    assert.equal(said.length, 1, `Reload asked ${said.length} time(s) before it threw what was typed away`);

});


test('a running session records an immediate and a scheduled tariff change, and shows the last signed session after stop', async () => {

    const root = await open(sessionsPage, '/sessions', [ 'meter:read', 'meter:run' ], aMeter(), drawn);

    type(field(root, '#start-form', 'tariffText'), '001;EUR;0;35;0;0');
    submit(root, '#start-form');

    await until(() => root.querySelector('#tariff-change-form') !== null, 'the tariff change form did not appear');

    // Immediate tariff change
    type(field(root, '#tariff-change-form', 'tariffText'), '001;EUR;0;25;0;0');
    submit(root, '#tariff-change-form');

    await until(() => root.textContent?.includes('Tariff changes (1)') === true, 'the recorded tariff change was not shown');

    // Scheduled tariff change
    type(field(root, '#tariff-change-form', 'at'), '2026-12-31T22:00:00Z');
    submit(root, '#tariff-change-form');

    await until(() => root.querySelector('#pending-tariff-change') !== null, 'the scheduled tariff change was not shown');

    // Stop and dismiss transient card -> last signed session from disk stays visible
    root.querySelector<HTMLButtonElement>('#stop')!.click();
    await until(() => root.querySelector<HTMLTextAreaElement>('#document')?.value.includes('"SD":"session"') === true,
                'the signed session was not shown');

    root.querySelector<HTMLButtonElement>('#dismiss-document')!.click();
    await until(() => root.querySelector('#last-session') !== null, 'the persisted last session card was not shown');
    assert.ok(root.querySelector<HTMLTextAreaElement>('#last-document')!.value.includes('"SD":"session"'));

});
