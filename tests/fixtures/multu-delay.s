	.set	noreorder
	.set	nomacro
	beq	$2,$0,.L1
	multu	$3,$4
	.set	macro
	.set	reorder

	mfhi	$5
	multu	$5,$6
.L1:
