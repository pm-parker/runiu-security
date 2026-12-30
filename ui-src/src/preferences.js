import { reactive, watch } from 'vue'

const key = 'runiu-sky-style-1'
const defaults = { theme:'light', density:'normal', reduced:false, hints:true, expand:false }
let stored
try {stored=JSON.parse(localStorage.getItem(key))} catch {}
export const pref = reactive({ ...defaults, ...(stored||{}) })
const system = window.matchMedia('(prefers-color-scheme: dark)')
function paint(){
  const r = document.documentElement
  r.dataset.theme = pref.theme === 'auto' ? (system.matches?'dark':'light') : pref.theme
  r.dataset.density = pref.density
  r.classList.toggle('reduce', pref.reduced)
  try{localStorage.setItem(key,JSON.stringify(pref))}catch{}
}
watch(pref,paint,{immediate:true})
system.addEventListener?.('change',paint)
export const restoreAppearance=()=>Object.assign(pref,defaults)
