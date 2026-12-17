import 'uplot/dist/uPlot.min.css'
import './app.css'
import { mount } from 'svelte'
import App from './App.svelte'
import { live, theme } from './lib/state.svelte'

theme.apply()
live.start()
mount(App, { target: document.getElementById('app')! })
