function revealAnswer() {
	const item = document.getElementById(location.hash.slice(1))
	if (item instanceof HTMLDetailsElement) item.open = true
}
window.addEventListener('hashchange', revealAnswer)
revealAnswer()

const steps = document.querySelectorAll('.steps button')
const demo = document.querySelector('.demo')
const stages = [
	{time: 'Knock', offset: 88, label: 'Requesting access'},
	{time: '49:12', offset: 18, label: 'Allowed'},
	{time: '00:00', offset: 100, label: 'Expired'}
]
steps.forEach((step, index) => {
	step.addEventListener('click', () => {
		for (const button of steps)
			button.setAttribute('aria-pressed', String(button === step))
		const stage = stages[index]
		demo.dataset.state = String(index)
		demo.querySelector('strong').textContent = stage.time
		demo.querySelector('#arc').style.strokeDashoffset = String(stage.offset)
		demo.querySelector('.status').textContent = `203.0.113.42 · ${stage.label}`
	})
})
