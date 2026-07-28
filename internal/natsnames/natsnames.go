package natsnames

const (
	InvokeSubjectPrefix = "qunerve.invoke."
	EventSubjectPrefix  = "qunerve.events."
	EventStreamName     = "QUNERVE_EVENTS"
	EventStreamFilter   = "qunerve.events.>"
	StateBucketName     = "qunerve-state"
	RoutesBucketName    = "qunerve-routes"

	ControlBucketName          = "qunerve-control"
	ControlStatusStreamName    = "QUNERVE_CONTROL_STATUS"
	ControlStatusSubjectPrefix = "qunerve.control.status."
	ControlStatusStreamFilter  = "qunerve.control.status.>"
)
