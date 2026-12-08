import {parentPort,workerData} from 'node:worker_threads';
import {pass} from './lv4s.mjs';
parentPort.postMessage(pass(workerData.layers,workerData.back));
